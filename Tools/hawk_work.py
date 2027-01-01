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
import uuid
from xml.etree import ElementTree

core = records = case = programs = None # hawk_core, hawk_records, hawk_case, hawk_programs
MARKS, INDICATORS, KNOWN, CHECKED = "marks.json", "indicators.json", "known_good.db", "indicators.json"
WHAT = {"follow": "Follow up", "report": "Goes into the report", "normal": "Normal"}
MOST_MARKS, MOST_INDICATORS, MOST_RULES = 5000, 20000, 500
TYPES = {"ip": "Address", "domain": "Name", "url": "Web address", "hash": "File hash", "file": "File name", "text": "Text"}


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
    """The indicators of a list: plain text, CSV, STIX 2 (JSON) or OpenIOC (XML). Returns (items, number of lines without one)."""
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace") if isinstance(data, bytes) else data
    out, lost = {}, 0

    def add(got, note):
        if got and len(out) < MOST_INDICATORS:
            out.setdefault(got, {"type": got[0], "value": got[1], "note": core._clean(note, 200).strip(), "source": core._clean(source, 120)})
        return bool(got)

    if re.match(r"\s*<(\?xml|ioc\b|openioc\b)", text, re.I):
        for d in definitions(text, source):
            for leaf in _leaves(d["logic"]):
                lost += not (leaf["type"] and add((leaf["type"], leaf["value"]), d["name"]))
        return list(out.values()), lost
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


def rules(root):
    """The conditions of OpenIOC files: which indicators have to be there together."""
    path = _path(root, INDICATORS)
    return _load(root, INDICATORS, "rules") if os.path.isfile(path) and "rules" in core._read_json(path) else []


# OpenIOC 1.0 and 1.1: a tree of AND and OR with single terms at its ends. What a term means is in its name.
_TERMS = [(r"(md5sum|sha1sum|sha256sum|md5|sha1|sha256)$", "hash"), (r"(remoteip|ipv4address|network/ip|dnsentryitem/recorddata/ipv4address)$", "ip"),
          (r"(network/dns|dnsentryitem/(host|recordname)|recorddata/host|urlhistoryitem/hostname|network/host)$", "domain"), (r"(urlhistoryitem/url|network/uri|fileDownloadHistoryItem/sourceurl)$", "url"),
          (r"(fileitem/filename|processitem/name|prefetchitem/applicationfilename|moduleitem/name|driveritem/drivername)$", "file"),
          (r"(path|registryitem/\w+|serviceitem/\w+|handle/name|taskitem/\w+|arguments|commandline|username|eventlogitem/message|useragent|cookiename|strings?/\w+|fullpath)$", "text")]


def _is_xml(data):
    return bool(re.match(br"(\xef\xbb\xbf)?\s*<" if isinstance(data, bytes) else r"\ufeff?\s*<", data)) or isinstance(data, bytes) and data[:2] in (b"\xff\xfe", b"\xfe\xff") and data[2:4] in (b"<\0", b"\0<")


def definitions(data, source=""):
    """The conditions in an OpenIOC file: [{name, source, logic}]. `logic` is {"all": [...]}, {"any": [...]} or one term."""
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace") if isinstance(data, bytes) else data.lstrip("\ufeff")
    if re.search(r"<!(doctype|entity)", text, re.I):                  # never needed, and a way to fill the memory
        raise core.HawkError("This XML file defines entities. An OpenIOC file does not need them, so it was not read.")
    try:
        top = ElementTree.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", text))
    except (ElementTree.ParseError, ValueError, RecursionError) as exc:
        raise core.HawkError("The XML file is damaged: %s" % core._clean(exc, 120))
    bare = lambda e: e.tag.rpartition("}")[2].lower()
    count = [0]

    def read(e, depth):
        if bare(e) == "indicatoritem":
            count[0] += 1
            if count[0] > MOST_INDICATORS:
                raise core.HawkError("The file holds more than %d terms." % MOST_INDICATORS)
            where = next((x for x in e if bare(x) == "context"), None)
            value = core._clean(next((x.text or "" for x in e if bare(x) == "content"), ""), 500).strip()
            term = (where.get("search") or "" if where is not None else "").replace("\\", "/")
            how = (e.get("condition") or "is").lower()
            kind = next((k for rx, k in _TERMS if re.search(rx, term, re.I)), "")
            no = e.get("negate", "").lower() == "true" or how in ("isnot", "containsnot")
            plain = kind_of(value)
            if kind == "file" and how in ("is", "isnot") and re.match(r"[^\\/:*?\"<>|]{3,255}$", value):
                leaf = ("file", value.lower())
            elif kind in ("hash", "ip", "domain", "url") and plain and (plain[0] == kind or {kind, plain[0]} <= {"domain", "url", "ip"}):
                leaf = plain
            elif kind in ("text", "file", "url", "domain") and len(value) >= 6 and how not in ("matches", "greater-than", "less-than"):
                leaf = ("text", re.sub(r"^(hklm|hkey_local_machine|hkcu|hkey_current_user)\\", "", value.lower()))
            else:
                leaf = ("", value)
            return {"type": leaf[0], "value": leaf[1], "term": core._clean(term, 120), "not": no}
        parts = [x for x in (read(c, depth + 1) for c in e if bare(c) in ("indicator", "indicatoritem")) if x] if depth < 40 else []
        return {"all" if (e.get("operator") or "OR").upper() == "AND" else "any": parts} if parts else None
    out = []
    for ioc in [x for x in top.iter() if bare(x) == "ioc"] or [top]:       # version 1.1 has no such element
        name = next((x.text for x in ioc.iter() if bare(x) == "short_description" and x.text), "") or ioc.get("id") or "without a name"
        logic = [read(x, 0) for d in ioc.iter() if bare(d) in ("definition", "criteria") for x in d if bare(x) == "indicator"]
        logic = [x for x in logic if x]
        if logic:
            out.append({"name": core._clean(name, 200), "source": core._clean(source, 120), "logic": logic[0] if len(logic) == 1 else {"any": logic}})
    if not out:
        raise core.HawkError("This XML file holds no OpenIOC definition.")
    return out


def _leaves(logic):
    if "term" in logic:
        return [logic]
    return [x for part in logic.get("all") or logic.get("any") or [] for x in _leaves(part)]


def _meets(logic, state):
    """True, False, or None when it cannot be known. `state`: (type, value) -> the same for one indicator."""
    if "term" in logic:
        got = state(logic["type"], logic["value"]) if logic["type"] else None
        return got if got is None or not logic["not"] else not got
    parts = [_meets(x, state) for x in logic.get("all") or logic.get("any") or []]
    if "all" in logic:
        return False if False in parts else None if None in parts else True
    return True if True in parts else None if None in parts else False


def judge_rules(root, rows, hosts):
    """Every condition on every computer. `rows`: the result of check()."""
    at = {(r["type"], r["value"]): r for r in rows}
    out = []
    for d in rules(root):
        leaves, seen = _leaves(d["logic"]), []
        for h in hosts:
            def state(kind, value):
                r = at.get((kind, value))
                return None if not r or h in r["unable"] else any(w["host"] == h for w in r["where"])
            have = sorted({x["value"] for x in leaves if not x["not"] and x["type"] and state(x["type"], x["value"])})
            if have or any(x["not"] for x in leaves):
                met = _meets(d["logic"], state)
                seen.append({"host": h, "state": "met" if met else "not met" if met is False else "open", "have": have})
        out.append({"name": d["name"], "source": d["source"], "terms": len(leaves), "unknown": sorted({x["term"] for x in leaves if not x["type"]})[:20], "hosts": seen})
    return out


def openioc(items, name, by="", when=""):
    """Indicators as one OpenIOC 1.1 file. `items`: dicts with type and value. Any of them is enough."""
    from xml.sax.saxutils import escape, quoteattr
    terms = {"ip": ("PortItem", "PortItem/remoteIP", "IP"), "domain": ("Network", "Network/DNS", "string"), "url": ("UrlHistoryItem", "UrlHistoryItem/URL", "string"), "file": ("FileItem", "FileItem/FileName", "string"),
             "path": ("FileItem", "FileItem/FullPath", "string")}
    sums = {32: ("FileItem", "FileItem/Md5sum", "md5"), 40: ("FileItem", "FileItem/Sha1sum", "sha1"), 64: ("FileItem", "FileItem/Sha256sum", "sha256")}
    number = lambda x: str(uuid.uuid5(uuid.NAMESPACE_URL, "hawk:%s:%s" % (name, x)))
    lines, done = [], set()
    for x in items:
        value, kind = str(x["value"]), x["type"]
        term = sums.get(len(value)) if kind == "hash" else ("RegistryItem", "RegistryItem/KeyPath", "string") if kind == "path" and value[:2].upper() == "HK" else terms.get(kind)
        value = "".join(c for c in value if c >= " " and not "\ud800" <= c <= "\udfff" and c not in "\ufffe\uffff")
        if not term or (term, value) in done:
            continue
        done.add((term, value))
        lines.append('      <IndicatorItem id="%s" condition="%s" preserve-case="false" negate="false">\n        <Context document=%s search=%s type="mir"/>\n        <Content type="%s">%s</Content>\n      </IndicatorItem>'
                     % (number(term[1] + value), "contains" if kind in ("url", "path") else "is", quoteattr(term[0]), quoteattr(term[1]), term[2], escape(value)))
    return ('<?xml version="1.0" encoding="utf-8"?>\n<OpenIOC xmlns="http://openioc.org/schemas/OpenIOC_1.1" id="%s" last-modified="%s" published-date="%s">\n  <metadata>\n    <short_description>%s</short_description>\n'
            '    <authored_by>%s</authored_by>\n    <authored_date>%s</authored_date>\n  </metadata>\n  <criteria>\n    <Indicator id="%s" operator="OR">\n%s\n    </Indicator>\n  </criteria>\n  <parameters/>\n</OpenIOC>\n'
            % (number(""), when[:19], when[:19], escape(name), escape(by), when[:19], number("all"), "\n".join(lines)))


def add_indicators(root, data, source, by=""):
    """Add a list. Returns (new, already known, lines without an indicator)."""
    got, lost = parse(data, source)
    if not got:
        raise core.HawkError("No address, name, web address, file name or hash was found in it. One per line, a CSV file, STIX 2 (JSON) or OpenIOC (XML).")
    with case._Lock(_path(root, INDICATORS)):
        have = {(x["type"], x["value"]): x for x in indicators(root)}
        fresh = [x for x in got if (x["type"], x["value"]) not in have]
        if len(have) + len(fresh) > MOST_INDICATORS:
            raise core.HawkError("The list would hold more than %d indicators." % MOST_INDICATORS)
        for x in fresh:
            x.update(by=core._clean(by, 80), at=case._now())
        kept = {json.dumps(d, sort_keys=True): d for d in rules(root) + (definitions(data, source) if _is_xml(data) else [])}
        _save(_path(root, INDICATORS), {"hawk_indicators": 1, "items": list(have.values()) + fresh, "rules": list(kept.values())[:MOST_RULES]})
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
    lone = [("text", v) for v in want["text"]] + [("file", v) for v in want["file"] if not _TOKEN.match(v) or _TOKEN.match(v).group() != v]           # names with spaces or signs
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
            if x[1] in low:
                found.add(x)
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
        able = [h for h in ([h for h in hosts if h] or hosts) if (compared[h]["talk"] if t in ("ip", "domain", "url") else compared[h][size] if t == "hash" else compared[h]["names"] if t == "text" else compared[h]["list"])]
        spots = []
        for h, v in sorted(where.items()):
            got = db.get(v["numbers"][:1])
            spots.append(dict(v, host=h, record=got[0]["record"] if got else "", numbers=["R%d" % n for n in v["numbers"]], text=got[0]["text"][:300] if got else ""))
        rows.append(dict(x, state="found" if spots else "not found" if able else "not checked", where=spots, unable=[h for h in hosts if h and h not in able and h not in where]))
    rows.sort(key=lambda r: ({"found": 0, "not checked": 1, "not found": 2}[r["state"]], r["type"], r["value"]))
    doc = {"hawk_checked": 1, "rules": judge_rules(root, rows, [h for h in hosts if h] or hosts), "at": case._now(), "read_at": (case.summary(root) or {}).get("read_at", ""), "rows": rows,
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


def risk_text(t, most=40):
    """The programs to look at first, with every reason."""
    lines = []
    for i in programs.ranked(t["programs"])[:most]:
        p = t["programs"][i]
        if p["risk"]["level"]:
            lines.append("%3d  %-6s  %s (%s)  %s  [%s]" % (p["risk"]["points"], p["risk"]["level"], p["name"], p["pid"], (p["command"] or p["path"])[:160], p["record"]))
            lines += ["         +%d  %s%s" % (n, why, "  (%s)" % fid if fid else "") for n, why, fid in p["risk"]["why"]]
    return "\n".join(lines) or "No program of this list has a reason to look at it first. That does not prove that all are good."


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


def _good(root, hashes):
    """Those of the hashes that are on the list of known good files."""
    if not hashes or not known_path(root):
        return set()
    db = sqlite3.connect(known_path(root))
    try:
        return {h for h in hashes if db.execute("SELECT 1 FROM good WHERE sha = ?", (h,)).fetchone()}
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

def tree(root, host, source="", limit=6000, cases=None):
    """The programs of a computer, each below the one that started it, with its connections. `source`: a file with running
    programs, or "log" for the program starts that logs recorded. `cases`: the results of the case, for the risk of every
    program. Returns programs, sockets and what there is to choose from."""
    db = case.store(root)
    hosts = db.program_hosts()
    host = host or (hosts[0] if hosts else "")
    sockets, lists, kinds = db.sockets(host), {}, {}
    for p in db.programs(host):
        name = p["file"] if p["seen"] != "started" else "log"
        kinds[name] = p["seen"]
        lists.setdefault(name, []).append(p)
    if not lists:
        return {"hosts": hosts, "host": host, "sources": [], "source": "", "programs": [], "sockets": [], "more": 0}
    taken = {name: max(p["started"] or "" for p in rows) for name, rows in lists.items()}
    names = sorted((n for n in lists if n != "log"), key=lambda n: (kinds[n] == "running", taken[n]), reverse=True) + (["log"] if "log" in lists else [])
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
    if cases is not None:
        about = [f for c in cases if c["host"].lower() == host.lower() for f in c["findings"]]
        good = _good(root, {p["sha"].lower() for p in out if p["sha"]})
        for p, r in zip(out, programs.rate(out, found, about, indicators(root), good)):
            p["risk"] = r
    return {"hosts": hosts, "host": host, "sources": [{"id": n, "programs": len(lists[n]), "last": taken[n], "kind": kinds[n]} for n in names], "source": pick, "programs": out, "sockets": found[:20000], "more": more}


def tree_text(t):
    """The tree as text. A number in front of a program is its risk, when it has one."""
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
        risk = p.get("risk") or {"points": 0, "level": ""}
        lines.append("%s%s%s (%s)  %s  %s%s" % ("  " * min(d, 30), "[risk %d] " % risk["points"] if risk["level"] else "", p["name"], p["pid"], p["started"], p["command"][:200] or p["path"], "  [%s, %s]" % (p["user"], p["record"]) if p["user"] else "  [%s]" % p["record"]))
        lines += ["%s  -> %s:%s %s" % ("  " * min(d, 30), s["dst"], s["dport"], s["state"]) for s in wires.get(i, [])[:10]]
        stack += [(k, d + 1) for k in reversed(kids.get(i, []))]
    return "\n".join(lines)
