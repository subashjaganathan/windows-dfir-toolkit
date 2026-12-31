"""What the analyst adds while looking through a case. Kept in Hawk_Notes, never in the evidence.

    marks        a record to follow up, for the report, or a normal one, with a comment. Marks made in the viewer of a
                 collection (OPEN-RESULT.html) can be read in
    indicators   check the whole case against a list of addresses, names and file hashes: found where, not found, or
                 not possible because the case holds nothing to compare it with
    known files  a list of SHA-256 values of files that are known to be good. Searches can leave them out. Nothing is
                 deleted, and the number of hidden records is always shown

hawk_core loads this file and sets `core`, `records` and `case`. Standard library only, Python 3.6 or newer.
"""
import csv
import gzip
import io
import json
import os
import re
import sqlite3

core = records = case = None            # hawk_core, hawk_records, hawk_case
MARKS, INDICATORS, KNOWN, CHECKED = "marks.json", "indicators.json", "known_good.db", "indicators.json"
WHAT = {"follow": "Follow up", "report": "Goes into the report", "normal": "Normal"}
MOST_MARKS, MOST_INDICATORS = 5000, 20000
TYPES = {"ip": "Address", "domain": "Name", "url": "Web address", "hash": "File hash", "file": "File name"}


def _path(root, name):
    return os.path.join(os.path.realpath(root), core.NOTES_FOLDER, name)


def _load(root, name, key):
    path = _path(root, name)
    if not os.path.isfile(path) or os.path.islink(path):
        return []
    try:
        doc = core._read_json(path)
        return [x for x in doc[key] if isinstance(x, dict)]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise core.HawkError("%s cannot be read (%s). Repair or remove it: %s" % (name, core._clean(exc, 100), path))


# ---- marks -------------------------------------------------------------------------------------------------------

def marks(root):
    return _load(root, MARKS, "marks")


def _save(path, doc):
    """The antivirus deletes files that quote attack commands. Same content, some characters written as \\uXXXX."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp = "%s.%d.tmp" % (path, os.getpid())
    with open(temp, "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"[(/'<>&|$;=]", lambda m: "\\u%04x" % ord(m.group()), json.dumps(doc, indent=1)))
    os.replace(temp, path)


def _save_marks(root, rows):
    _save(_path(root, MARKS), {"hawk_marks": 1, "marks": rows})


def _same(m):
    return m.get("record") or (m["host"].lower(), m["file"], m["place"], m["text"][:200])


def mark(root, record, what, note="", by=""):
    """Mark one record, or take its mark away with what=''. Returns the mark."""
    by, note = core._clean(by, 80).strip(), core._clean(note, 2000).strip()
    if not by:
        raise core.HawkError("Enter your name. Every mark is signed.")
    if what not in WHAT and what != "":
        raise core.HawkError("Choose one of: " + ", ".join(WHAT))
    m = re.match(r"\s*R?(\d+)\s*$", str(record))
    row = case.store(root).get([int(m.group(1))]) if m else []
    if not row:
        raise core.HawkError("There is no such record.")
    r = row[0]
    new = {"host": r["host"], "file": r["file"], "place": r["place"], "time": r["time"], "kind": r["kind"], "user": r["user"], "text": r["text"][:2000],
           "what": what, "note": note, "by": by, "at": case._now(), "record": r["record"]}
    with case._Lock(_path(root, MARKS)):
        rows = [x for x in marks(root) if _same(x) != _same(new)]
        if what or note:
            rows.append(dict(new, what=what or "follow"))
        if len(rows) > MOST_MARKS:
            raise core.HawkError("There are already %d marks. Remove some first." % MOST_MARKS)
        _save_marks(root, rows)
    return new


def relink(root):
    """Record numbers change when a case is read again. The file and the place in it stay."""
    if not marks(root):
        return
    db = case.store(root)
    with case._Lock(_path(root, MARKS)):
        rows = marks(root)
        for m in rows:
            m["record"] = _find(db, m)
        _save_marks(root, rows)


def _find(db, m):
    found = m.get("time") and db.at(m["file"], m["place"], m["time"]) or db.at(m["file"], m["place"])
    words = case._plain(m["text"])[:160]
    exact = [r for r in found if words and words in case._plain(r["text"]) or case._plain(r["text"])[:160] and case._plain(r["text"])[:160] in case._plain(m["text"])]
    pick = exact or [r for r in found if r["time"] and r["time"] == m.get("time")] or (found if len(found) == 1 else [])
    if not pick and m.get("time"):                                  # the page of a collection can count its lines in another way
        near = [r for r in db.search((), after=m["time"], before=m["time"], limit=2000)[1] if r["host"].lower() == m["host"].lower()]
        same = [r for r in near if r["file"] == m["file"]]
        pick = [r for r in near if words and words == case._plain(r["text"])[:160]] or (same if len(same) == 1 else [])
    return pick[0]["record"] if pick else ""


def read_marks(root, data, by):
    """Take over the marks that were saved on the page of one collection. Returns (new or changed, without a record)."""
    by = core._clean(by, 80).strip()
    if not by:
        raise core.HawkError("Enter your name. Every mark is signed.")
    try:
        doc = json.loads(data.decode("utf-8-sig") if isinstance(data, bytes) else data)
        assert doc["hawk_marks"] == 1 and isinstance(doc["marks"], list)
        rows = [m for m in doc["marks"] if isinstance(m, dict)][:MOST_MARKS]
    except (ValueError, KeyError, TypeError, AssertionError):
        raise core.HawkError("This is no file with marks. On the page OPEN-RESULT.html choose My marks, then Save my marks.")
    host = core._clean(doc.get("host"), 200)
    root = os.path.realpath(root)
    # The collection that the page was made from holds the files of the marks. A computer can be collected more than once.
    names = {str(m.get("file") or "") for m in rows[:200]}
    have = lambda p: sum(1 for n in names if n and ".." not in n and os.path.isfile(os.path.join(p, n.replace("/", os.sep))))
    folders = [p for p, c in case._machines(root) if (c["host"] or "").lower() == host.lower()]
    folder = min(folders, key=lambda p: (-have(p), len(p))) if folders else None
    if folder is None:
        raise core.HawkError("The marks are from %s. There is no collection of that computer in this case." % (host or "an unknown computer"))
    base = os.path.relpath(folder, root).replace(os.sep, "/")
    db, new = case.store(root), []
    for m in rows:
        text = lambda k, n=300: core._clean(m.get(k), n)
        name = text("file", 1000)
        x = {"host": host, "file": name if base == "." else base + "/" + name, "place": text("place"), "time": text("time", 40), "kind": text("kind", 80), "user": text("user"),
             "text": text("text", 2000), "what": m.get("what") if m.get("what") in WHAT else "follow", "note": text("note", 2000), "by": by, "at": text("at", 40) or case._now(), "from": "viewer"}
        x["record"] = _find(db, x)
        twin = next((o for o in new if _same(o) == _same(x)), None)  # one record can stand at several times on that page
        if twin:
            twin["note"] = " / ".join(dict.fromkeys(n for n in (twin["note"], x["note"]) if n))
            twin["what"], twin["at"] = "report" if "report" in (twin["what"], x["what"]) else twin["what"], max(twin["at"], x["at"])
        else:
            new.append(x)
    with case._Lock(_path(root, MARKS)):
        have = {_same(m): m for m in marks(root)}
        changed = 0
        for x in new:
            old = have.get(_same(x))
            if old and old.get("at", "") >= x["at"]:
                continue
            have[_same(x)] = x
            changed += 1
        _save_marks(root, list(have.values())[:MOST_MARKS])
    return changed, sum(1 for x in new if not x["record"])


def marks_csv(rows):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Time (UTC)", "Computer", "Mark", "Comment", "By", "Marked at", "Kind", "User", "Text", "Evidence file", "Place", "Record"])
    for m in sorted(rows, key=lambda m: m["time"] or "9"):
        w.writerow([_cell(v) for v in (m["time"], m["host"], WHAT.get(m["what"], ""), m["note"], m["by"], m["at"], m["kind"], m["user"], m["text"], m["file"], m["place"], m.get("record", ""))])
    return "\ufeff" + out.getvalue()


def records_csv(rows):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Time (UTC)", "Computer", "Kind", "User", "Text", "Evidence file", "Place", "Record", "Stands for"])
    for r in rows:
        w.writerow([_cell(v) for v in (r["time"], r["host"], r["kind"], r["user"], r["text"], r["file"], r["place"], r["record"], r.get("count", 1))])
    return "\ufeff" + out.getvalue()


def _cell(v):
    """A text from the evidence must not start a formula in a spreadsheet."""
    v = str(v)
    return "'" + v if v and v[0] in "=+-@\t\r" and not re.match(r"-?\d+(\.\d+)?$", v) else v


# ---- indicators ----------------------------------------------------------------------------------------------------

_FILES = re.compile(r"(?i)\.(exe|dll|sys|scr|cpl|ocx|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|lnk|iso|img|vhdx?|jar|docm?|docx|xls[mxb]?|pptm?|pptx|rtf|pdf|zip|7z|rar|gz|tgz|bz2|xz|cab|txt|log|dat|bin|tmp|db|sh|py|pl|elf|so|ko|"
                    r"php|asp|aspx|jsp|war|html?|xml|json|csv|key|pem|bak|dmp|one|chm|inf|reg|url|service|conf)$")
_IP4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}$")
_IP6 = re.compile(r"(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f:]{3,39}$")
_NAME = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,23}$")
_STIX = re.compile(r"(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|file:name|file:hashes\.(?:'[^']+'|\"[^\"]+\"|[\w-]+))\s*=\s*'((?:[^'\\]|\\.)*)'")
_HEADER = re.compile(r"(?i)^(type|value|indicator|ioc|comment|note|description|date|source|tag|sha-?256|sha-?1|md5|hash|ip|domain|url|file|file ?name|name|address|ipv?[46]|hostname|first.?seen|last.?seen|threat|confidence)s?$")


def _plain_value(v):
    """hxxp://bad[.]example -> http://bad.example"""
    v = v.strip().strip("\"'`<>").strip()
    v = re.sub(r"(?i)^hxxp", "http", v)
    return re.sub(r"\[(?:\.|dot)\]|\((?:\.|dot)\)|\{\.\}", ".", v, flags=re.I).replace("[:]", ":").replace("[://]", "://").replace("[@]", "@").strip()


def kind_of(value):
    """(type, value as it is compared) of one indicator, or None when it is none."""
    v = _plain_value(value).rstrip(".,;")
    low = v.lower()
    if not v or len(v) > 1000:
        return None
    if re.match(r"[0-9a-f]+$", low) and len(low) in (32, 40, 64):
        return "hash", low
    if re.match(r"(?:https?|ftp)://[^/\s]{3,}", low):
        rest = re.sub(r"^\w+://", "", low).rstrip("/")
        return ("url", rest) if "/" in rest else kind_of(re.sub(r"^[^@]*@", "", rest))
    port = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):\d{1,5}$", low)
    low = port.group(1) if port else low
    if _IP4.match(low):
        return ("ip", ".".join(str(int(x)) for x in low.split("."))) if all(int(x) < 256 for x in low.split(".")) and low not in ("0.0.0.0", "127.0.0.1", "255.255.255.255") else None
    if _IP6.match(low) and low.strip(":0") not in ("", "1"):
        return "ip", low
    name = re.split(r"[\\/]", low)[-1]
    if _FILES.search(name) and re.match(r"[^\\/:*?\"<>|]{3,255}$", name) and ("/" not in low or re.match(r"[/~%.]|[a-z]:", low)):
        return "file", name
    if _NAME.match(low):
        return "domain", low
    return None


def parse(data, source=""):
    """The indicators of a list: plain text, CSV, or STIX 2 (JSON). Returns (items, number of lines without one)."""
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace") if isinstance(data, bytes) else data
    out, lost = {}, 0

    def add(got, note):
        if got and len(out) < MOST_INDICATORS:
            out.setdefault(got, {"type": got[0], "value": got[1], "note": core._clean(note, 200).strip(), "source": core._clean(source, 120)})
        return bool(got)

    if text.lstrip()[:1] in "[{":
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("objects"), list):
            for o in doc["objects"]:
                if isinstance(o, dict) and o.get("type") == "indicator":
                    hits = _STIX.findall(str(o.get("pattern") or ""))
                    for what, v in hits:
                        v = re.sub(r"\\(.)", r"\1", v)
                        add(("file", v.lower()) if what == "file:name" and v else kind_of(v), str(o.get("name") or ""))
                    lost += not hits
            return list(out.values()), lost
        if doc is not None:                                         # any other JSON: every text in it
            stack = [doc]
            while stack:
                x = stack.pop()
                if isinstance(x, (dict, list)):
                    stack += list(x.values()) if isinstance(x, dict) else x
                elif isinstance(x, str):
                    add(kind_of(x), "")
            return list(out.values()), 0
    lines = [s for s in text.splitlines() if s.strip() and s.strip()[0] not in "#;"]
    sep = next((c for c in "\t;," if lines and sum(c in s for s in lines[:20]) * 2 > len(lines[:20])), "")
    for i, cells in enumerate(csv.reader(lines, delimiter=sep) if sep else ([s] for s in lines)):
        note = " ".join(c.strip() for c in cells if c.strip() and not kind_of(c) and not _HEADER.match(c.strip())) if len(cells) > 1 else ""
        good = [add(kind_of(c), note) for c in cells]
        if not any(good) and len(cells) == 1:                       # words around it: "C2 server 203.0.113.9"
            good = [add(kind_of(w), cells[0]) for w in re.split(r"[\s,;|]+", cells[0])]
        if not any(good) and not (i == 0 and any(_HEADER.match(c.strip()) for c in cells)):
            lost += 1
    return list(out.values()), lost


def indicators(root):
    return _load(root, INDICATORS, "items")


def add_indicators(root, data, source, by=""):
    """Add a list. Returns (new, already known, lines without an indicator)."""
    got, lost = parse(data, source)
    if not got:
        raise core.HawkError("No address, name, web address, file name or hash was found in it. One per line, a CSV file or STIX 2 (JSON).")
    with case._Lock(_path(root, INDICATORS)):
        have = {(x["type"], x["value"]): x for x in indicators(root)}
        fresh = [x for x in got if (x["type"], x["value"]) not in have]
        if len(have) + len(fresh) > MOST_INDICATORS:
            raise core.HawkError("The list would hold more than %d indicators." % MOST_INDICATORS)
        for x in fresh:
            x.update(by=core._clean(by, 80), at=case._now())
        _save(_path(root, INDICATORS), {"hawk_indicators": 1, "items": list(have.values()) + fresh})
    return len(fresh), len(got) - len(fresh), lost


def clear_indicators(root):
    for p in (_path(root, INDICATORS), os.path.join(os.path.realpath(root), case.FOLDER, CHECKED)):
        if os.path.isfile(p):
            os.remove(p)


_TOKEN = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")
_HEX = re.compile(r"(?<![0-9a-f])[0-9a-f]{32,64}(?![0-9a-f])")
_SIX = re.compile(r"(?<![0-9a-f:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![0-9a-f:])")
_TALK = {"event", "log", "audit", "network", "web request", "web page", "download", "command"}


def check(root, say=lambda s: None):
    """Compare every record of the case with the list and save the result. Returns it."""
    items = indicators(root)
    if not items:
        raise core.HawkError("There are no indicators yet. Add a list first.")
    db = case.store(root)
    want = {t: {x["value"] for x in items if x["type"] == t} for t in TYPES}
    lone = [v for v in want["file"] if not _TOKEN.match(v) or _TOKEN.match(v).group() != v]           # names with spaces or signs
    sites = {}
    for v in want["url"]:
        sites.setdefault(re.split(r"[/:?]", v)[0], []).append(v)
    hits, compared, new = {}, {}, {"records": 0, "first": "", "last": "", "files": 0}
    say("Comparing the records")
    one_token = want["ip"] | want["domain"] | want["file"]
    # A short list is looked up as plain text first. That is several times faster than cutting every record into words.
    every = [x["value"] for x in items if not any(y["value"] != x["value"] and y["value"] in x["value"] for y in items)] if len(items) <= 200 else []
    sizes = {len(v) for v in want["hash"]}
    six = any(":" in v for v in want["ip"])
    # Whether a record can hold such a thing at all decides between "not found" and "could not be checked".
    for n, host, time, kind, text in db.each():
        low = text.lower()
        c = compared.get(host)
        if c is None:
            c = compared[host] = {"talk": 0, 32: 0, 40: 0, 64: 0, "names": 0, "list": False}
        if sizes and not all(c[s] for s in sizes):                  # does the case hold hashes of this kind at all?
            for x in _HEX.findall(low):
                if len(x) in c:
                    c[len(x)] += 1
        found = set()
        if kind in _TALK:
            c["talk"] += 1
        c["names"] += 1
        if every and not any(v in low for v in every):
            continue
        for t in set(_TOKEN.findall(low)):
            if t in one_token:
                found |= {(k, t) for k in ("ip", "domain", "file") if t in want[k]}
            if t in sites:
                found |= {("url", u) for u in sites[t] if u in low}
            if want["domain"]:                                      # a name below a listed one belongs to it
                rest = t.partition(".")[2]
                while "." in rest:
                    if rest in want["domain"]:
                        found.add(("domain", rest))
                    rest = rest.partition(".")[2]
        for x in lone:
            if x in low:
                found.add(("file", x))
        if want["hash"]:
            for x in _HEX.findall(low):
                if x in want["hash"]:
                    found.add(("hash", x))
        if six:
            found |= {("ip", x) for x in _SIX.findall(low) if x in want["ip"]}
        for f in found:
            h = hits.setdefault(f, {}).setdefault(host, dict(new, numbers=[], paths=[]))
            h["records"] += 1
            if time:
                h["first"], h["last"] = min(h["first"] or time, time), max(h["last"], time)
            if len(h["numbers"]) < 5:
                h["numbers"].append(n)
    base = os.path.realpath(root)
    for f in db.files():                                            # the lists of all files of a disk
        full = os.path.join(base, f["path"].replace("/", os.sep))
        if not re.search(r"\.body(\.gz)?$", f["path"]) or not os.path.isfile(full):
            continue
        say("Comparing the list of all files of %s" % f["host"])
        compared.setdefault(f["host"], {"talk": 0, 32: 0, 40: 0, 64: 0, "names": 0, "list": False})["list"] = True
        if not want["file"]:
            continue
        with (gzip.open if full.endswith(".gz") else open)(full, "rt", encoding="utf-8", errors="replace", newline="\n") as fh:
            for line in fh:
                if every and not any(v in line.lower() for v in want["file"]):
                    continue
                path = line.split("|", 2)[1] if line.count("|") >= 10 else ""
                if path.endswith((" ($FILE_NAME)", " ($FILE_NAME) (deleted)")):
                    continue
                gone = path.endswith(" (deleted)")
                name = re.split(r"[\\/]", path[:-10] if gone else path)[-1].lower()
                if name in want["file"]:
                    h = hits.setdefault(("file", name), {}).setdefault(f["host"], dict(new, numbers=[], paths=[]))
                    h["files"] += 1
                    if len(h["paths"]) < 20:
                        h["paths"].append(path)
    rows = []
    hosts = sorted(compared)
    for x in items:
        where, t, size = hits.get((x["type"], x["value"]), {}), x["type"], len(x["value"])
        able = [h for h in ([h for h in hosts if h] or hosts) if (compared[h]["talk"] if t in ("ip", "domain", "url") else compared[h][size] if t == "hash" else compared[h]["list"])]
        spots = []
        for h, v in sorted(where.items()):
            got = db.get(v["numbers"][:1])
            spots.append(dict(v, host=h, record=got[0]["record"] if got else "", numbers=["R%d" % n for n in v["numbers"]], text=got[0]["text"][:300] if got else ""))
        rows.append(dict(x, state="found" if spots else "not found" if able else "not checked", where=spots, unable=[h for h in hosts if h and h not in able and h not in where]))
    rows.sort(key=lambda r: ({"found": 0, "not checked": 1, "not found": 2}[r["state"]], r["type"], r["value"]))
    doc = {"hawk_checked": 1, "at": case._now(), "read_at": (case.summary(root) or {}).get("read_at", ""), "rows": rows,
           "compared": [{"host": h or "logs without a computer name", "records": c["names"], "talk": c["talk"], "list": c["list"]} for h, c in sorted(compared.items())]}
    _save(os.path.join(base, case.FOLDER, CHECKED), doc)
    return doc


def checked(root):
    """The last check, or None. `old`: the case or the list changed since."""
    path = os.path.join(os.path.realpath(root), case.FOLDER, CHECKED)
    if not os.path.isfile(path):
        return None
    try:
        doc = core._read_json(path)
    except (OSError, ValueError):
        return None
    if doc.get("hawk_checked") != 1:
        return None
    doc["old"] = doc["read_at"] != (case.summary(root) or {}).get("read_at", "") or {(x["type"], x["value"]) for x in doc["rows"]} != {(x["type"], x["value"]) for x in indicators(root)}
    return doc


def indicators_csv(doc):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Type", "Indicator", "Result", "Computer", "Records", "Files on the disk", "First time (UTC)", "Record", "Example", "Note", "From list"])
    for r in doc["rows"]:
        for s in r["where"] or [{}]:
            w.writerow([_cell(v) for v in (TYPES[r["type"]], r["value"], {"found": "Found", "not found": "Not found", "not checked": "Could not be checked"}[r["state"]], s.get("host", ""), s.get("records", ""),
                                           s.get("files", ""), s.get("first", ""), s.get("record", ""), s.get("text", "") or "; ".join(s.get("paths", [])), r["note"], r["source"])])
    return "\ufeff" + out.getvalue()


# ---- known files -----------------------------------------------------------------------------------------------------

def known_path(root):
    p = _path(root, KNOWN)
    return p if os.path.isfile(p) and not os.path.islink(p) else ""


def add_known(root, stream, source):
    """Take SHA-256 values from a text or CSV file (one per line, any column). Returns (new, all)."""
    os.makedirs(os.path.dirname(_path(root, KNOWN)), exist_ok=True)
    db = sqlite3.connect(_path(root, KNOWN))
    try:
        db.executescript("CREATE TABLE IF NOT EXISTS good(sha TEXT PRIMARY KEY) WITHOUT ROWID; CREATE TABLE IF NOT EXISTS lists(name TEXT, at TEXT, added INTEGER);")
        before, seen = db.execute("SELECT count(*) FROM good").fetchone()[0], []

        def rows():
            for line in stream:
                for x in re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])", line.decode("ascii", "replace") if isinstance(line, bytes) else line):
                    if not seen:
                        seen.append(x)
                    yield (x.lower(),)
        db.executemany("INSERT OR IGNORE INTO good VALUES(?)", rows())
        after = db.execute("SELECT count(*) FROM good").fetchone()[0]
        if seen:
            db.execute("INSERT INTO lists VALUES(?,?,?)", (core._clean(source, 200), case._now(), after - before))
        db.commit()
    finally:
        db.close()
    if not seen:
        if not after:
            os.remove(_path(root, KNOWN))
        raise core.HawkError("No SHA-256 value was found in it (64 characters, 0 to 9 and a to f).")
    return after - before, after


def known(root):
    """How many known files there are, and from which lists."""
    p = known_path(root)
    if not p:
        return {"count": 0, "lists": []}
    db = sqlite3.connect("file:%s?mode=ro" % records._url(p), uri=True)
    try:
        return {"count": db.execute("SELECT count(*) FROM good").fetchone()[0], "lists": [dict(zip(("name", "at", "added"), r)) for r in db.execute("SELECT name, at, added FROM lists ORDER BY at")]}
    except sqlite3.Error as exc:
        raise core.HawkError("The list of known files cannot be read (%s): %s" % (core._clean(exc, 100), p))
    finally:
        db.close()


def clear_known(root):
    if known_path(root):
        os.remove(known_path(root))


# ---- search ------------------------------------------------------------------------------------------------------------

def _when(text, what):
    text = str(text or "").strip()
    if not text:
        return ""
    m = re.match(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d)(:\d\d)?)?Z?$", text)
    if not m:
        raise core.HawkError("Write %s as 2026-12-18 or 2026-12-18 05:59 (UTC)." % what)
    return m.group(1) + "T" + (m.group(2) or ("00:00" if what == "From" else "23:59")) + (m.group(3) or (":00" if what == "From" else ":59")) + "Z"


def around(when, minutes):
    """The time so many minutes before and after."""
    at = records._seconds(when[:19] + "Z")
    return records._epoch(at - minutes * 60), records._epoch(at + minutes * 60)


def search(root, words="", host="", kind="", user="", after="", before="", match="", near="", minutes=5, fold=False, hide=False, like="", limit=50, skip=0):
    """One search for every page and command. `near`: a record number; then everything around its time, on every computer."""
    db = case.store(root)
    db.good = known_path(root)
    try:
        rx = records.pattern(match) if match else None
    except ValueError as exc:
        raise core.HawkError(str(exc))
    number = lambda v: int(re.match(r"\s*R?(\d+)\s*$", str(v)).group(1)) if re.match(r"\s*R?(\d+)\s*$", str(v)) else 0
    after, before, centre = _when(after, "From"), _when(before, "To"), None
    if near:
        row = db.get([number(near)])
        if not row or not row[0]["time"]:
            raise core.HawkError("That record has no time." if row else "There is no such record.")
        centre = row[0]
        after, before = around(centre["time"], max(1, min(1440, int(minutes))))
    what = dict(words=split(words), host=host, kind=kind, after=after, before=before, user=user, match=rx, like=number(like) if like else 0)
    try:
        if fold and not like:
            lines, total, rows = db.folded(limit=limit, skip=skip, hide=hide, **what)
        else:
            total, rows = db.search(limit=limit, skip=skip, hide=hide, **what)
            lines = total
        hidden = db.hidden(**what) if hide else 0
    except ValueError as exc:
        raise core.HawkError(str(exc))
    own = {m["record"]: m for m in marks(root) if m.get("record")}
    for r in rows:
        if r["record"] in own:
            r["mark"], r["note"] = own[r["record"]]["what"], own[r["record"]]["note"]
    return {"total": total, "lines": lines, "rows": rows, "hidden": hidden, "after": after, "before": before, "near": centre["record"] if centre else ""}


def split(words):
    """Words, and phrases in quotation marks."""
    if isinstance(words, (list, tuple)):
        return list(words)
    return [a or b for a, b in re.findall(r'"([^"]+)"|(\S+)', str(words or ""))]


# ---- programs --------------------------------------------------------------------------------------------------------------

def tree(root, host, source="", limit=6000):
    """The programs of a computer, each below the one that started it, with its connections. `source`: a file with running
    programs, or "log" for the program starts that logs recorded. Returns programs, sockets and what there is to choose from."""
    db = case.store(root)
    hosts = db.program_hosts()
    host = host or (hosts[0] if hosts else "")
    programs, sockets = db.programs(host), db.sockets(host)
    lists = {}
    for p in programs:
        lists.setdefault(p["file"] if p["seen"] == "running" else "log", []).append(p)
    if not lists:
        return {"hosts": hosts, "host": host, "sources": [], "source": "", "programs": [], "sockets": [], "more": 0}
    taken = {name: max(p["started"] or "" for p in rows) for name, rows in lists.items()}
    names = sorted((n for n in lists if n != "log"), key=lambda n: taken[n], reverse=True) + (["log"] if "log" in lists else [])
    pick = source if source in lists else names[0]
    rows = lists[pick]
    more = max(0, len(rows) - limit)
    rows = rows[-limit:]
    if pick == "log":
        wires = [s for s in sockets if s["time"] and s["pid"]]
    else:                                                       # connections of the same collection
        home = {f["path"]: f["path"].rpartition("/")[0] for f in db.files()}
        near = home.get(pick, pick.rpartition("/")[0])
        wires = [s for s in sockets if home.get(s["file"], "").startswith(near) or near.startswith(home.get(s["file"], "") or "?")]
        if any(s["state"] for s in wires):
            wires = [s for s in wires if s["state"]]            # of the moment, not from a log
    by = {}
    for i, p in enumerate(rows):
        by.setdefault(p["pid"], []).append(i)

    def owner(pid, when):
        """The program that had this number at that time. Numbers are used again."""
        best = None
        for i in by.get(pid, []):
            t = rows[i]["started"] or ""
            if not when or not t or t <= when:
                best = i
        return best
    out = []
    for i, p in enumerate(rows):
        up = owner(p["parent"], p["started"]) if p["parent"] else None
        out.append(dict(p, record="R%d" % p["record"], up=up if up != i else None))
    for i, p in enumerate(out):                                 # two programs never stand below each other
        seen, q = {i}, p["up"]
        while q is not None and q not in seen:
            seen.add(q)
            q = out[q]["up"]
        if q is not None:
            p["up"] = None
    found = []
    for s in wires:
        o = owner(s["pid"], s["time"] if pick == "log" else "")
        if o is not None:
            found.append(dict(s, record="R%d" % s["record"], of=o))
    return {"hosts": hosts, "host": host, "sources": [{"id": n, "programs": len(lists[n]), "last": taken[n]} for n in names], "source": pick, "programs": out, "sockets": found[:20000], "more": more}


def tree_text(t):
    kids, wires, lines = {}, {}, []
    for i, p in enumerate(t["programs"]):
        kids.setdefault(p["up"], []).append(i)
    for s in t["sockets"]:
        if s["dst"] and s["dport"]:
            wires.setdefault(s["of"], []).append(s)
    stack = [(i, 0) for i in reversed(kids.get(None, []))]
    while stack:
        i, d = stack.pop()
        p = t["programs"][i]
        lines.append("%s%s (%s)  %s  %s%s" % ("  " * min(d, 30), p["name"], p["pid"], p["started"], p["command"][:200] or p["path"], "  [%s, %s]" % (p["user"], p["record"]) if p["user"] else "  [%s]" % p["record"]))
        lines += ["%s  -> %s:%s %s" % ("  " * min(d, 30), s["dst"], s["dport"], s["state"]) for s in wires.get(i, [])[:10]]
        stack += [(k, d + 1) for k in reversed(kids.get(i, []))]
    return "\n".join(lines)
