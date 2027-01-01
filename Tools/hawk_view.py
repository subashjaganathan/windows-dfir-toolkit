"""Build the viewer of one finished collection: OPEN-RESULT.html, to look at everything that was collected.

The page needs no server, no program and no internet. It opens from the folder in any current browser. Its data
lies in the folder Hawk_View in small packed pieces, and the page loads only what is being looked at. The
evidence is only read. On Windows computers without Python, Scripts/Infrastructure/DFIR_View.cs builds the same
data; both follow the format below. Standard library only, Python 3.6 or newer.

Hawk_View/index.hawk    HAWK_INDEX({...}): about, items, tables, timeline, notes
Hawk_View/t1.hawk ...   HAWK_PART("t1", "..."): rows of the timeline, oldest first, as packed JSON:
                      [time, kind, label, file, place, user, text, 1 when the zone of the time is not known]
Hawk_View/a1_1.hawk ... the rows of table a1, one list of cells each
Hawk_View/p.hawk        the running programs and their connections
"""
import base64
import csv
import datetime
import gzip
import json
import os
import re
import shutil
import sqlite3
import tempfile
import zlib

core = records = None                     # set by hawk_core
FORMAT = 1
FOLDER, PAGE = "Hawk_View", "OPEN-RESULT.html"
TIME_ROWS, TABLE_ROWS, FILE_ROWS = 4000, 2000, 10000
CELL, TEXT = 4000, 900                    # characters kept of a cell and of a line of the timeline

_ASIDE = re.compile(r"(?i)^(ChainOfCustody|chain_of_custody|metadata|collector\w*|ArtifactType|Hostname|CollectedAt\w*|CollectionTime|GeneratedAt|ToolVersion|tool_version|OutputDirectory|report_type)$")
_WHEN = re.compile(r"(?i)(utc|time|date|created|modified|accessed|changed|written|first|last|start|seen|joined|opened|deleted|expires|logon|install|boot)")
_NOW = re.compile(r"(?i)^(CollectionTime|CollectedAt\w*|GeneratedAt|UtcNow|ParentStartTime|ShownCreatedUtc|timestamp|NextRunTime|\w*Expir\w*|PasswordChangeable\w*)$")
_STAMP = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d)?")
# Not in the timeline: lists about the collection itself, and copies of what is read from the original files.
_NOT_TIMED = re.compile(r"(?i)^(Collection_Report|COLLECTION_ITEMS|Evidence_|Path_List|PATHS|Raw_Artifacts|raw_files|MFT_USN|Registry_Hive_Export|EventLogs_Raw|Timeline|Risk_Findings|Correlation_|IOC|IndicatorMatch|"
                        r"Collector_Footprint|Security_EventLog|System_EventLog|PowerShell_EventLog|Logon_Sessions|Log_Rules|OTHER_LOGS|EventTimes)")
_NOT_SHOWN = re.compile(r"(?i)^(Collection_Report|COLLECTION_ITEMS|COLLECTION_MANIFEST|Collector_Footprint|Evidence_(Manifest|Package))|\.hash\.json$|\.sha256\.json$")


def _text(v):
    """One cell: a value of the evidence as readable text."""
    if v is None or v == "":
        return ""
    if v is True or v is False:
        return "yes" if v else "no"
    if isinstance(v, (int, float)):
        return v if abs(v) < 1 << 53 else str(v)
    if isinstance(v, str):
        m = re.match(r"/Date\((-?\d+)", v)
        return (records._epoch(int(m.group(1)) / 1000.0) if m else v.replace("\0", ""))[:CELL]
    if isinstance(v, dict):
        return "; ".join("%s: %s" % (k, _text(x)) for k, x in v.items() if x not in (None, "", [], {}))[:CELL]
    return ", ".join(str(_text(x)) for x in v)[:CELL]


def _pack(name, rows):
    z = zlib.compressobj(6, zlib.DEFLATED, 31)
    data = z.compress(json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")) + z.flush()
    return 'HAWK_PART("%s","%s");' % (name, base64.b64encode(data).decode())


class Table:
    """One table of the viewer, written in parts while it grows."""

    def __init__(self, out, number, name, path, file, cols, size=TABLE_ROWS):
        self.out, self.id, self.size, self.parts, self.held = out, "a%d" % number, size, 0, []
        self.info = {"id": self.id, "name": name, "path": path, "file": file, "cols": cols, "rows": 0, "parts": 0, "size": size}

    def add(self, row):
        self.held.append(row)
        self.info["rows"] += 1
        if len(self.held) == self.size:
            self.flush()

    def flush(self):
        if self.held:
            self.parts += 1
            name = "%s_%d" % (self.id, self.parts)
            with open(os.path.join(self.out, name + ".hawk"), "w", encoding="ascii") as fh:
                fh.write(_pack(name, self.held))
            self.held = []
        self.info["parts"] = self.parts


def short_name(file, about):
    """The kind of a result file: its name without computer, case and time."""
    name = re.sub(r"\.(json|tsv|csv|txt|gz|body)\b", "", os.path.basename(file))
    name = re.sub(r"_\d{8}[_T]\d{6}Z?$", "", name)
    for part in (about.get("host"), about.get("case")):
        if part:
            name = re.sub(r"(?i)_" + re.escape(re.sub(r"[^\w.\-]", "_", part)) + r"(?=_|$)", "", name)
    return name or os.path.basename(file)


class Builder:
    def __init__(self, root, out, say):
        self.root, self.out, self.say = root, out, say
        self.tables, self.notes, self.times, self.about, self.items = [], [], [], {}, []
        self.windows, self.blocks = False, {}

    # -- what the collection says about itself
    def collection(self):
        for n in sorted(os.listdir(self.root)):
            if re.match(r"(?i)Collection_Report_.*\.json$", n) and not n.endswith(".hash.json"):
                j = self.json(os.path.join(self.root, n))
                if not isinstance(j, dict):
                    continue
                c = j.get("ChainOfCustody")
                self.windows = c is not None
                c = c or {}
                self.about = {"host": c.get("Hostname") or j.get("host") or "", "case": c.get("CaseNumber") or j.get("case") or "", "by": c.get("Investigator") or j.get("investigator") or "",
                              "started": c.get("CollectedAt") or j.get("started") or "", "finished": j.get("FinishedAt") or j.get("finished") or "",
                              "admin": bool(c.get("IsAdmin") if c else j.get("root")), "mode": j.get("Mode") or j.get("mode") or "", "tool": c.get("ToolVersion") or core.CORE_VERSION}
                for i in j.get("Items") or j.get("items") or []:
                    g = lambda a, b: i.get(a) if a in i else i.get(b)
                    kb = i["SizeBytes"] / 1024.0 if "SizeBytes" in i else i.get("size_kb") or 0
                    self.items.append([g("Group", "group") or "", g("Name", "name") or "", i.get("What") or "", g("Status", "status") or "", g("Files", "files") or 0, int(kb),
                                       [[r.get("Text") or r.get("text") or "", r.get("Fix") or r.get("fix") or ""] for r in g("Reasons", "reasons") or []]])
        if not self.about:
            raise core.HawkError("This is no finished collection: there is no Collection_Report in %s." % self.root)
        self.about["system"] = "windows" if self.windows else "linux"
        self.about["os"] = ""
        self.end = (records.Clock().value(self.about["finished"]) or records.Clock().value(self.about["started"]))

    def json(self, path):
        try:
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                return json.load(fh)
        except (OSError, ValueError, RecursionError) as exc:
            self.notes.append("%s could not be read (%s)." % (os.path.basename(path), type(exc).__name__))
            return None

    def table(self, name, path, file, cols, size=TABLE_ROWS):
        t = Table(self.out, len(self.tables) + 1, name, path, file, cols, size)
        self.tables.append(t)
        return t

    # -- the results of the collection scripts
    def results(self):
        self.say("Tables")
        for n in sorted(os.listdir(self.root)) + sorted(os.path.join(d, n) for d in os.listdir(self.root) if re.match(r"(?i)(Prefetch|commands|EventTimes)", d) and os.path.isdir(os.path.join(self.root, d))
                                                         for n in os.listdir(os.path.join(self.root, d))):
            full, base = os.path.join(self.root, n), os.path.basename(n)
            if _NOT_SHOWN.search(base) or not os.path.isfile(full) or not os.path.getsize(full):
                continue
            name, shown = short_name(n, self.about), n.replace(os.sep, "/")
            if base.lower().endswith(".json"):
                j = self.json(full)
                if isinstance(j, dict) and isinstance(j.get("findings"), list):
                    self.findings(name, shown, j)
                elif isinstance(j, dict):
                    self.walk(name, "", shown, j, 0)
                elif isinstance(j, list) and j:
                    self.rows(name, "Data", shown, j)
            elif re.search(r"(?i)\.(tsv|csv)(\.gz)?$", base):
                self.lines(name, shown, full)
            elif re.search(r"(?i)\.body(\.gz)?$", base):
                self.files(name, shown, full)
        for d, _, names in os.walk(self.root):
            if os.path.basename(d) == FOLDER:
                continue
            for n in names:
                full = os.path.join(d, n)
                shown = os.path.relpath(full, self.root).replace(os.sep, "/")
                if d != self.root and n.lower().endswith(".body") and not re.match(r"EventTimes", shown):
                    self.files("EventTimes", shown, full)
                elif os.path.basename(d) == "commands" and n.lower().endswith(".txt") and 0 < os.path.getsize(full) < 5 << 20:
                    with open(full, encoding="utf-8", errors="replace") as fh:
                        self.block("Commands", n[:-4], shown, fh.read())

    def walk(self, name, path, shown, d, depth):
        """A result of the Windows toolkit: every list becomes a table, single values one table of their own."""
        single = []
        for k, v in d.items():
            if not depth and _ASIDE.match(str(k)) or v in (None, "", [], {}):
                continue
            where = "%s.%s" % (path, k) if path else str(k)
            if isinstance(v, list):
                self.rows(name, where, shown, v)
            elif isinstance(v, dict) and depth < 4 and any(isinstance(x, (list, dict)) and x for x in v.values()):
                self.walk(name, where, shown, v, depth + 1)
            elif isinstance(v, dict) and depth < 4 and len(v) > 1:
                t = self.table(name, where, shown, ["Name", "Value"])
                for a, b in v.items():
                    t.add([str(a), _text(b)])
            else:
                single.append([str(k), _text(v)])
        if single:
            t = self.table(name, path or "Summary", shown, ["Name", "Value"])
            for r in single:
                t.add(r)

    def rows(self, name, path, shown, v):
        cols = []
        for r in v:
            if isinstance(r, dict):
                cols += [k for k in r if k not in cols and k not in ("Hostname", "CollectionTime")]
        if not cols:
            t = self.table(name, path, shown, ["Value"])
            for r in v:
                t.add([_text(r)])
            return
        t = self.table(name, path, shown, cols)
        when = [] if _NOT_TIMED.match(name) or name == "Program_History" and path in ("FileChanges", "ProgramFiles", "MassRenames") and self.lists else [c for c in cols if _WHEN.search(c) and not _NOW.match(c)]
        for i, r in enumerate(v):
            r = r if isinstance(r, dict) else {cols[0]: r}
            t.add([_text(r.get(c)) for c in cols])
            if when:
                self.timed(name, path, shown, r, i, when)

    def timed(self, name, path, shown, r, i, when):
        """Every time in a row of a table becomes a line of the timeline."""
        found = {}
        for c in when:
            for x in r[c] if isinstance(r.get(c), list) else [r.get(c)]:
                if isinstance(x, str) and (_STAMP.match(x) or x.startswith("/Date(")):
                    t = records.Clock(self.end).value(x)
                    if t and "1990" < t < "2100":
                        found.setdefault(t, [])
                        if c not in found[t]:
                            found[t].append(c)
        if found:
            rest = "; ".join("%s: %s" % (k, _text(v)) for k, v in r.items() if k not in when and v not in (None, "", [], {}, False) and not re.search(r"(?i)^(Hostname|CollectionTime)$|sha|md5", k))
            user = next((str(r[k]) for k in ("User", "UserName", "Username", "Owner", "Account") if isinstance(r.get(k), str)), "")
            for t, what in found.items():
                self.times.append((t, name, path, shown, "%s[%d]" % (path, i), user, ("%s. %s" % (", ".join(what), rest))[:TEXT], 0))

    def findings(self, name, shown, j):
        """A result of the Linux toolkit: long outputs become tables, short ones lines of one list."""
        notes = self.table(name, "Summary", shown, ["What", "Description", "Values", "Read at"])
        for i, f in enumerate(j["findings"]):
            data, small = f.get("data"), {}
            for k, v in (data if isinstance(data, dict) else {"value": data}).items():
                if isinstance(v, str) and v.count("\n") > 1:
                    self.block(name, "%s.%s" % (f.get("subcategory") or i, k), shown, v)
                elif isinstance(v, list) and len(v) > 1 and isinstance(v[0], dict):
                    self.rows(name, "%s.%s" % (f.get("subcategory") or i, k), shown, v)
                elif v not in (None, "", [], {}):
                    small[k] = v
            notes.add([f.get("subcategory") or "", _text(f.get("description")), _text(small), f.get("timestamp") or ""])

    def block(self, name, path, shown, text):
        """The output of a command: with columns when its first line names them, otherwise line by line."""
        lines = [x for x in text.splitlines() if x.strip()]
        if not lines:
            return
        head = lines[0].split()
        if "PID" in head and head[-1] in ("CMD", "COMMAND") and all(len(x.split(None, len(head) - 1)) == len(head) for x in lines[1:20]):
            t = self.table(name, path, shown, head)
            for x in lines[1:]:
                p = x.split(None, len(head) - 1)
                t.add([c[:CELL] for c in p] + [""] * (len(head) - len(p)))
            return
        t = self.blocks.get((shown, path)) or self.blocks.setdefault((shown, path), self.table(name, path, shown, ["Line"]))
        for x in lines:
            t.add([x[:CELL]])

    def lines(self, name, shown, full):
        """A table that the collection saved as text."""
        with (gzip.open(full, "rt", encoding="utf-8-sig", errors="replace") if full.endswith(".gz") else open(full, encoding="utf-8-sig", errors="replace")) as fh:
            tab = ".tsv" in os.path.basename(full).lower()
            source = (x.rstrip("\r\n").split("\t") for x in fh) if tab else csv.reader(fh)
            try:
                cols = [c.strip().lstrip("#") or "Column" for c in next(source)]
                t = self.table(name, "", shown, cols)
                for r in source:
                    t.add([c[:CELL] for c in r[:len(cols)]] + [""] * (len(cols) - len(r)))
            except (StopIteration, csv.Error, EOFError, OSError) as exc:
                if not isinstance(exc, StopIteration):
                    self.notes.append("%s was read in part (%s)." % (shown, type(exc).__name__))

    def files(self, name, shown, full):
        """Every file and folder of the disk, with its times (body format)."""
        self.say("List of all files")
        t = self.table("All_Files", re.sub(r"_files$", "", short_name(shown, {})) if self.windows else "", shown, ["Path", "Type", "Bytes", "Created", "Written", "Details changed", "Read", "Deleted", "Entry"], FILE_ROWS)
        with (gzip.open(full, "rt", encoding="utf-8", errors="replace", newline="\n") if full.endswith(".gz") else open(full, encoding="utf-8", errors="replace", newline="\n")) as fh:
            for line in fh:
                p = line.rstrip("\n").split("|")
                if len(p) < 11:
                    continue
                path, p = "|".join(p[1:-9]), p[-9:]
                if path.endswith((" ($FILE_NAME)", " ($FILE_NAME) (deleted)")):                     # the second dates of a file: they are in the timeline
                    continue
                gone = path.endswith(" (deleted)")
                num = [int(x) if x.lstrip("-").isdigit() else 0 for x in p[4:]]
                t.add([path[:-10] if gone else path, "folder" if p[1][:1] == "d" else "link" if p[1][:1] == "l" else "file", num[0], num[4], num[2], num[3], num[1], 1 if gone else 0, p[0]])

    # -- the timeline
    def timeline(self, days):
        self.say("Timeline")
        tmp = tempfile.mkdtemp(prefix="hawk-view-", dir=self.out)
        try:
            who = {"folder": self.root, "host": self.about["host"], "collected_at": self.about["started"], "addresses": [], "kinds": set(), "findings": [], "shift": 0}
            got = records.build(self.root, tmp, [who], core._module("hawk_logs"), False, None, lambda s: None, days, False)
            path = os.path.join(tmp, "records.db")
            self.programs(records.Store(path))
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE more(time TEXT, kind TEXT, label TEXT, path TEXT, pos TEXT, user TEXT, text TEXT, unsure INTEGER)")
            db.executemany("INSERT INTO more VALUES(?,?,?,?,?,?,?,?)", self.times)
            leave = "('collected','table row')" if self.windows else "('table row')"
            # The Linux scripts save the end of the logs as well. The whole logs are there, so these copies are left out.
            copies = "" if self.windows or not any(re.match(r"RawLogs_", n) for n in os.listdir(self.root)) else "AND NOT (r.kind = 'collected' AND (f.path GLOB 'logs_*' OR f.path GLOB 'applogs_*' OR f.path GLOB 'logcollect_*' OR f.path GLOB 'auditd_*'))"
            sql = ("SELECT time, kind, label, path, pos, user, text, unsure FROM (SELECT r.time, r.kind, r.label, f.path, r.pos, r.user, substr(r.text,1,%d) AS text, 1 - r.sure AS unsure FROM records r "
                   "JOIN files f ON f.id = r.file WHERE r.time != '' AND r.kind NOT IN %s %s UNION ALL SELECT * FROM more) ORDER BY time, path, pos" % (TEXT, leave, copies))
            names, held, parts, days_, counts = {"kinds": {}, "labels": {}, "files": {}}, [], [], {}, {}
            number = lambda what, v: names[what].setdefault(v, len(names[what]))
            total = 0

            def flush():
                name = "t%d" % (len(parts) + 1)
                with open(os.path.join(self.out, name + ".hawk"), "w", encoding="ascii") as fh:
                    fh.write(_pack(name, held))
                parts.append([held[0][0], held[-1][0]])
                del held[:]
            for t, kind, label, file, pos, user, text, unsure in db.execute(sql):
                held.append([t, number("kinds", kind), number("labels", label), number("files", file), pos, user, text] + ([1] if unsure else []))
                days_[t[:10]] = days_.get(t[:10], 0) + 1
                counts[kind] = counts.get(kind, 0) + 1
                total += 1
                if len(held) == TIME_ROWS:
                    flush()
            if held:
                flush()
            db.close()
            for f in got["files"]:
                if f["status"] != records.READ and f["reason"] and not re.search(r"(?i)no reader|Hawk_View", f["reason"]) and len(self.notes) < 200:
                    self.notes.append("%s: %s. %s" % (f["path"], f["status"], f["reason"]))
            self.line = {"rows": total, "size": TIME_ROWS, "parts": parts, "days": days_, "counts": counts, "file_days": days, "program_days": max(days, records.PROGRAM_DAYS),
                         "kinds": list(names["kinds"]), "labels": list(names["labels"]), "files": list(names["files"])}
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def programs(self, store):
        """The programs that ran at the collection, with their connections."""
        progs, socks = [], []
        for host in {h for h in ([self.about["host"]] + [r[0] for r in store._all("SELECT DISTINCT host FROM programs")]) if h is not None}:
            progs += [[p["pid"], p["parent"], p["parent_name"], p["name"], p["path"], p["command"], p["user"], p["started"], p["sha"], p["signed"], p["file"]] for p in store.programs(host) if p["seen"] == "running"]
            socks += [[s["pid"], s["src"], s["sport"], s["dst"], s["dport"], s["state"]] for s in store.sockets(host) if s["state"] != "event"]
        seen, once = set(), []
        for p in progs:
            if (p[0], p[3]) not in seen:
                seen.add((p[0], p[3]))
                once.append(p)
        seen = set()
        self.running = len(once)
        self.risk(once, socks)
        with open(os.path.join(self.out, "p.hawk"), "w", encoding="ascii") as fh:
            fh.write(_pack("p", {"programs": once, "sockets": [s for s in socks if not (tuple(s) in seen or seen.add(tuple(s)))]}))

    def risk(self, progs, socks):
        """Adds to every program [points, level, reasons]. Without the findings of a later analysis."""
        try:
            tools = core._work_tools()
            by = {}
            for i, p in enumerate(progs):
                by.setdefault(p[0], i)
            names = ("pid", "parent", "parent_name", "name", "path", "command", "user", "started", "sha", "signed")
            rows = [dict(zip(names, p), seen="running", up=by.get(p[1]) if by.get(p[1]) != i else None) for i, p in enumerate(progs)]
            wires = [{"of": by[s[0]], "dst": s[3]} for s in socks if s[0] in by]
            found = [f for c in core.load(self.root) for f in c["findings"]]
            for p, r in zip(progs, tools.programs.rate(rows, wires, found)):
                p.append([r["points"], r["level"], r["why"]])
        except core.HawkError:                              # a folder without a readable result: the list stays without risk
            for p in progs:
                p.append([0, "", []])

    def index(self):
        for t in self.tables:
            t.flush()
        for n in os.listdir(self.root):
            if re.match(r"(?i)system_info_.*\.json$", n) and not n.endswith(".hash.json"):
                j = self.json(os.path.join(self.root, n)) or {}
                s = j.get("System") if isinstance(j.get("System"), dict) else {}
                m = re.search(r'PRETTY_NAME=\\?"([^"\\]+)', json.dumps(j))
                self.about["os"] = ("%s %s" % (s.get("OSCaption") or "", s.get("OSVersion") or "")).strip() or (m.group(1) if m else "")
                self.about["boot"] = records.Clock(self.end).value(s.get("LastBootTime") or "")
                self.about["zone"] = (j.get("ChainOfCustody") or {}).get("TimeZone") or ""
        doc = {"format": FORMAT, "made": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "about": self.about, "end": self.end, "items": self.items,
               "tables": [t.info for t in self.tables if t.info["rows"]], "timeline": self.line, "running": self.running, "notes": self.notes}
        with open(os.path.join(self.out, "index.hawk"), "w", encoding="ascii") as fh:
            fh.write("HAWK_INDEX(%s);" % json.dumps(doc, separators=(",", ":")))


def make(root, target="", say=lambda s: None, days=0):
    """Build the viewer of the collection in `root` and return the path of its page."""
    root = os.path.realpath(root)
    target = os.path.realpath(target or root)
    out = os.path.join(target, FOLDER)
    if os.path.isdir(out):
        if not all(re.match(r"(index|p|t\d+|a\d+_\d+)\.hawk$|hawk-view-", n) for n in os.listdir(out)):
            raise core.HawkError("%s holds files of something else. Nothing was changed." % out)
        shutil.rmtree(out)
    os.makedirs(out)
    b = Builder(root, out, say)
    try:
        b.collection()
        b.lists = any(re.match(r"EventTimes", n) for n in os.listdir(root))
        b.results()
        b.timeline(days or records.DAYS)
        b.index()
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    page = os.path.join(target, PAGE)
    shutil.copyfile(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hawk_view.html"), page)
    return page
