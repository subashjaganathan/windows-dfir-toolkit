"""A folder for work by hand: the original files as they were collected, and tables that open with a double click.

Hawk_Manual/START-HERE.html   what is here, with links
Hawk_Manual/ORIGINALS.csv     every original file: where it was, where it lies now, SHA-256, programs that open it
Hawk_Manual/Originals/        originals that lay in an archive, byte for byte. The others are linked where they are
Hawk_Manual/Tables/           one table for each kind of record, with a column for each field
Hawk_Manual/Timeline.csv      everything with a time, in the layout that Timesketch and spreadsheets read

The evidence is only read. Programs, scripts that were saved as suspicious, and documents stay in their archive:
they could be harmful. Standard library only.
"""

import csv
import hashlib
import html
import os
import re
import shutil
import sqlite3

core = records = case = skills = None         # set by hawk_core

FOLDER = "Hawk_Manual"
ROWS = 1000000                                # a spreadsheet holds 1,048,576 rows
COLUMNS = 40
_PAIR = re.compile(r"(?:^|; )([A-Za-z_][\w .()/%-]{0,48}): ")
_BAD_NAMES = re.compile(r"(?i)^(con|prn|aux|nul|com\d|lpt\d)(\.|$)")

# What opens the original. The first program is on every computer or free; all of them only read.
_OPEN = (
    (r"(?i)\.evtx$", "Windows event log", "Event Viewer (double click), EvtxECmd, Hayabusa, Chainsaw, Splunk"),
    (r"(?i)(^|[/_])(sam|security|software|system|ntuser\.dat|usrclass\.dat|amcache\.hve|default|components)(\.hiv|\.hve|\.reg)?$", "Registry", "Registry Explorer, RegRipper"),
    (r"(?i)\.pf$", "Prefetch: program starts", "PECmd, WinPrefetchView"),
    (r"(?i)(^|[/_])\$?mft(\.bin)?$", "File table of the disk (MFT)", "MFTECmd, then Timeline Explorer"),
    (r"(?i)usnjrnl|\$j(\.bin)?$", "Change journal of the disk", "MFTECmd"),
    (r"(?i)\$?logfile(\.bin)?$", "Transaction log of the disk", "LogFileParser"),
    (r"(?i)srudb\.dat$", "Network and program use (SRUM)", "SrumECmd"),
    (r"(?i)\.(automatic|custom)destinations-ms$", "Jump list", "JLECmd"),
    (r"(?i)\.lnk$", "Shortcut", "LECmd"),
    (r"(?i)\.journal~?$", "System journal", "journalctl --file=FILE"),
    (r"(?i)[/_][wb]tmp([-.]\d+)?$", "Logons", "last -f FILE, utmpdump FILE"),
    (r"(?i)audit\.log(\.\d+)?$", "Audit log", "ausearch -if FILE -i, or a text editor"),
    (r"(?i)\.(pcap|pcapng|cap|etl)$", "Network recording", "Wireshark"),
    (r"(?i)\.(sqlite3?|db)$|/(history|cookies|places\.sqlite|web data|login data)$", "Database", "DB Browser for SQLite"),
    (r"(?i)\.(dmp|raw|lime|mem|vmem)$", "Memory", "Volatility 3, MemProcFS"),
    (r"(?i)\.(e01|dd|img|vhdx?|vmdk)$", "Disk image", "FTK Imager, Autopsy, Arsenal Image Mounter"),
    (r"(?i)\.(csv|tsv)$", "Table", "a spreadsheet, Timeline Explorer"),
    (r"(?i)\.jsonl?$", "JSON", "a text editor, jq"),
    (r"(?i)\.xml$", "XML", "a text editor or browser"),
    (r"(?i)\.gz$", "Packed log", "7-Zip, zcat"),
)
# Kinds of files that are safe to unpack: they are data, not programs.
_UNPACK = {"log", "log with columns", "text", "settings", "typed commands", "audit log", "system journal", "Windows event log", "database", "browser history", "shortcut", "jump list", "JSON", "table (CSV)",
           "registry journal", "download record", "recycle bin entry", "file table", "program starts (prefetch)"}
_LEAVE = {"program", "document or package", "passwords or keys", "downloaded content", "picture, film or sound", "archive", "disk image", "memory copy"}
_OWN = ("result of the tool", "checksum list", "malware scan")


def opens_with(path, kind=""):
    for rx, what, tools in _OPEN:
        if re.search(rx, path):
            return what, tools
    return (kind[:1].upper() + kind[1:] if kind else "File"), "a text editor" if kind in ("log", "text", "settings", "typed commands", "log with columns", "audit log") else "depends on the program that wrote it"


def _safe(path):
    """A path from an archive as a path below one folder that every system accepts."""
    out = []
    for part in re.split(r"[\\/]+", path):
        part = re.sub(r'[<>:"|?*\x00-\x1f]', "_", part).rstrip(". ")
        if part in ("", ".", ".."):
            continue
        out.append("_" + part if _BAD_NAMES.match(part) else part[:120])
    text = "/".join(out)
    if len(text) > 150:                       # Windows stops at 260 characters for the whole path
        text = "long/%s_%s" % (hashlib.sha256(path.encode("utf-8", "replace")).hexdigest()[:10], out[-1][-60:])
    return text or "unnamed"


def _name(text):
    return re.sub(r"[^\w.-]+", "_", text).strip("_.")[:90] or "other"


def _cell(v):
    """A text from the evidence must not start a formula in a spreadsheet."""
    v = str(v).replace("\0", "")
    v = re.sub(r"[\r\n]+", " ", v)
    return "'" + v if v and v[0] in "=+-@\t" and not re.match(r"-?\d+(\.\d+)?$", v) else v[:32000]


def _fields(text, label):
    """The fields of a record: "event 4624: A: 1; B: 2" -> {"A": "1", "B": "2"}. Empty when it is one line of text."""
    if label and text.startswith(label + ": "):
        text = text[len(label) + 2:]
    marks = list(_PAIR.finditer(text))
    if not marks or marks[0].start() != 0:
        return {}
    out = {}
    for a, b in zip(marks, marks[1:] + [None]):
        out.setdefault(a.group(1), text[a.end():b.start() if b else len(text)])
    return out


class _Table:
    """A CSV file that starts a new part before a spreadsheet would cut it off."""

    def __init__(self, path, head):
        self.path, self.head, self.rows, self.part, self.files, self.fh = path, head, 0, 0, [], None

    def row(self, cells):
        if self.fh is None or self.rows and self.rows % ROWS == 0:
            self.close()
            self.part += 1
            name = self.path if self.part == 1 else "%s_part%d.csv" % (self.path[:-4], self.part)
            os.makedirs(os.path.dirname(name), exist_ok=True)
            self.fh = open(name, "w", encoding="utf-8-sig", newline="")
            self.files.append(name)
            self.out = csv.writer(self.fh)
            self.out.writerow(self.head)
        self.out.writerow([_cell(c) for c in cells])
        self.rows += 1

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None


def _tables(db, out, say):
    """One table for each computer and kind of record; events one for each log."""
    group = "CASE WHEN kind = 'event' AND instr(label, ' event ') > 0 THEN substr(label, 1, instr(label, ' event ') - 1) WHEN kind IN ('collected', 'audit') THEN label ELSE '' END"
    made, used = [], set()
    for host, kind, sub, n in db.execute("SELECT host, kind, %s AS sub, count(*) FROM records GROUP BY host, kind, sub ORDER BY host, kind, sub" % group).fetchall():
        say("Table %s, %s" % (host or "other logs", sub or kind))
        want = ("host = ? AND kind = ? AND %s = ?" % group, [host, kind, sub])
        seen = {}
        for label, text in db.execute("SELECT label, text FROM records WHERE %s LIMIT 5000" % want[0], want[1]):
            for k in _fields(text, label):
                seen[k] = seen.get(k, 0) + 1
        keys = sorted(sorted(seen, key=lambda k: -seen[k])[:COLUMNS], key=list(seen).index) if seen else []
        base = path = os.path.join(out, "Tables", _name(host or "other_logs"), _name((kind + "_" if kind != "collected" else "") + (sub or ("" if kind != "collected" else "other"))))
        i = 1
        while path.lower() in used:
            i += 1
            path = "%s_%d" % (base, i)
        used.add(path.lower())
        event = kind == "event"
        t = _Table(path + ".csv", ["Time (UTC)"] + (["Event ID"] if event else []) + ["User"] + keys + ["Text"] + ["Evidence file", "Place", "Record"])
        for rid, when, user, pos, label, text, file in db.execute("SELECT r.id, r.time, r.user, r.pos, r.label, r.text, f.path FROM records r LEFT JOIN files f ON f.id = r.file WHERE %s ORDER BY r.time = '', r.time, r.id"
                                                                  % want[0].replace("label", "r.label").replace("host = ?", "r.host = ?").replace("kind", "r.kind"), want[1]):
            f = _fields(text, label) if keys else {}
            t.row([when.replace("T", " ").rstrip("Z")] + ([label.rsplit(" ", 1)[-1]] if event else []) + [user] + [f.get(k, "") for k in keys] + [text, file or "", pos, "R%d" % rid])
        t.close()
        made += [{"file": os.path.relpath(p, out).replace(os.sep, "/"), "host": host or "Logs without a computer", "name": sub or kind[:1].upper() + kind[1:], "rows": n, "part": i + 1 if len(t.files) > 1 else 0} for i, p in enumerate(t.files)]
    return made


def _timeline(db, out, say):
    say("Timeline")
    t = _Table(os.path.join(out, "Timeline.csv"), ["datetime", "timestamp_desc", "message", "computer", "user", "source", "record"])
    for rid, when, kind, label, text, host, user, file in db.execute("SELECT r.id, r.time, r.kind, r.label, r.text, r.host, r.user, f.path FROM records r LEFT JOIN files f ON f.id = r.file WHERE r.time != '' ORDER BY r.time, r.id"):
        t.row([when.replace("Z", "+00:00"), label or kind, text, host, user, file or "", "R%d" % rid])
    t.close()
    return [os.path.basename(p) for p in t.files], t.rows


def _originals(root, out, files, say):
    rows, unpack = [], []
    for f in files:
        if f["kind"] in _OWN or f["kind"].startswith("collected") or not f["size"]:
            continue
        what, tools = opens_with(f["path"].split("!")[-1], f["kind"])
        inside = "!" in f["path"]
        r = {"host": f["host"], "path": f["path"], "size": f["size"], "what": what, "tools": tools, "sha256": "", "at": "" if inside else f["path"], "note": ""}
        rows.append(r)
        if f["path"].count("!") > 1:
            r["note"] = "In an archive inside an archive. Unpack it by hand."
        elif inside and (f["kind"] in _LEAVE or f["path"].endswith(".suspect")):
            r["note"] = "Left in its archive: it could be harmful or private."
        elif inside and (f["kind"] in _UNPACK or f["kind"].startswith(("logons", "registry", "browser")) or any(re.search(rx, f["path"]) for rx, _, _ in _OPEN)):
            unpack.append((f, r))
        elif inside:
            r["note"] = "Left in its archive: unknown kind."
        elif f["path"].endswith((".suspect", ".deleted")):
            r["what"], r["tools"], r["note"] = "Copy of a suspicious or deleted file", "Hawk Malware Scan", "Do not open it with a double click."
    need, free = sum(f["size"] for f, _ in unpack), shutil.disk_usage(out).free
    if need + (1 << 30) > free:
        raise core.HawkError("Not enough space: the originals need %d MB and %d MB are free. Choose another folder with -o." % (need >> 20, free >> 20))
    say("Unpacking %d original files (%d MB)" % (len(unpack), need >> 20))
    by, used = {id(f): r for f, r in unpack}, set()
    for f, data in skills._contents(root, [f for f, _ in unpack if f["size"] <= skills.MAX_FILE]):
        r = by[id(f)]
        if data is None:
            r["note"] = "It could not be unpacked."
            continue
        target = "Originals/%s/%s" % (_name(f["host"] or "other"), _safe(f["path"].partition("!")[2]))
        while target.lower() in used:
            target += "_2"
        used.add(target.lower())
        full = os.path.join(out, *target.split("/"))
        try:
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(data)
            os.chmod(full, 0o444)
        except OSError as exc:
            r["note"] = "It could not be written (%s)." % type(exc).__name__
            continue
        r["at"], r["sha256"] = target, hashlib.sha256(data).hexdigest()
    for f, r in unpack:
        if f["size"] > skills.MAX_FILE:
            r["note"] = "Larger than %d MB: left in its archive." % (skills.MAX_FILE >> 20)
    # Files that were never packed keep their place. Their hash is made here, so that a copy can be compared.
    for r in rows:
        if r["at"] and not r["sha256"]:
            h = hashlib.sha256()
            try:
                with open(os.path.join(root, *r["at"].split("/")), "rb") as fh:
                    for part in iter(lambda: fh.read(1 << 20), b""):
                        h.update(part)
                r["sha256"] = h.hexdigest()
            except OSError:
                r["note"] = "It could not be read."
            r["at"] = "../" * 1 + r["at"] if os.path.dirname(os.path.abspath(out)) == os.path.abspath(root) else os.path.join(os.path.abspath(root), *r["at"].split("/"))
    t = _Table(os.path.join(out, "ORIGINALS.csv"), ["Computer", "What it is", "Open it with", "File here", "Where it was in the evidence", "Size", "SHA-256", "Note"])
    for r in rows:
        t.row([r["host"], r["what"], r["tools"], r["at"], r["path"], r["size"], r["sha256"], r["note"]])
    t.close()
    return rows


_CSS = """:root{color-scheme:light dark;--ink:#14213a;--mut:#526078;--line:#dde3ec;--bg:#f3f5f9;--panel:#fff;--go:#0b5cad}@media(prefers-color-scheme:dark){:root{--ink:#e8eef9;--mut:#a3b1c9;--line:#263553;--bg:#0b1324;--panel:#131e34;--go:#6bbcff}}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,sans-serif}main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}h1{font-size:26px;margin:0 0 6px}h2{font-size:18px;margin:0 0 8px}p{max-width:75ch;margin:0 0 10px}
section{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:16px 20px;margin:16px 0}a{color:var(--go)}.m{color:var(--mut);font-size:13px}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:6px 12px 6px 0;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--mut);font-size:13px;font-weight:600}td:last-child,.n{white-space:nowrap}"""


def _page(out, tables, timeline, rows, originals, doc):
    e = lambda v: html.escape(str(v), True)
    link = lambda p, text: '<a href="%s">%s</a>' % (e("/".join(_quote(x) for x in p.split("/"))), e(text))
    body = ["<h1>Evidence for work by hand</h1><p>Every table opens with a double click. Every original file is unchanged and opens in the program that is named for it. Times are UTC. A long text is cut in the tables; the original holds all of it.</p>",
            "<section><h2>Start with these</h2><table><tr><td>%s</td><td>Everything that has a time, in one list: %s rows. The same file can be read into Timesketch or Timeline Explorer.</td></tr><tr><td>%s</td><td>All original files with their SHA-256, and the programs that open them.</td></tr></table></section>"
            % (" ".join(link(p, p) for p in timeline) or "No record has a time", "{:,}".format(rows), link("ORIGINALS.csv", "ORIGINALS.csv"))]
    hosts = {}
    for t in tables:
        hosts.setdefault(t["host"], []).append(t)
    for host, ts in hosts.items():
        body.append("<section><h2>Tables: %s</h2><table><tr><th>Table</th><th>Rows</th></tr>%s</table></section>" % (e(host), "".join(
            "<tr><td>%s</td><td>%s</td></tr>" % (link(t["file"], t["name"] + (" (part %d)" % t["part"] if t["part"] else "")), "{:,}".format(t["rows"])) for t in ts)))
    kinds = {}
    for r in originals:
        k = kinds.setdefault((r["what"], r["tools"]), [0, 0, "", 0])
        k[0] += 1
        k[1] += r["size"]
        if r["at"]:
            k[2] = k[2] or r["at"]
        else:
            k[3] += 1
    first = lambda p: link(p, "first one") if p and not re.match(r"[A-Za-z]:|/", p) and not p.endswith((".suspect", ".deleted")) else ""
    body.append("<section><h2>Original files</h2><p>Files that lay in an archive were unpacked into the folder Originals. Programs, documents and password stores stay in the archive, because they could be harmful or private.</p>"
                "<table><tr><th>What it is</th><th>Open it with</th><th>Files</th><th></th></tr>%s</table></section>" % "".join(
                    "<tr><td>%s</td><td>%s</td><td class=n>%s%s</td><td>%s</td></tr>" % (e(w), e(tools), "{:,}".format(k[0]), " (%d left packed)" % k[3] if k[3] else "", first(k[2])) for (w, tools), k in sorted(kinds.items(), key=lambda x: -x[1][0])[:40]))
    body.append('<p class="m">Made by Hawk %s from the case that was read on %s UTC. The evidence was only read. Column Record holds the number that Hawk uses in its findings and reports.</p>' % (e(core.CORE_VERSION), e(str(doc.get("read_at", ""))[:16].replace("T", " "))))
    with open(os.path.join(out, "START-HERE.html"), "w", encoding="utf-8") as fh:
        fh.write('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
                 "<title>Evidence for work by hand</title><style>%s</style></head><body><main>%s</main></body></html>" % (_CSS, core.mark() + "".join(body) + core.CREDIT))


def _quote(part):
    return "".join(c if re.match(r"[\w.~-]", c, re.A) else "".join("%%%02X" % b for b in c.encode("utf-8")) for c in part)


def make(root, target="", say=lambda s: None):
    """Build the folder. Returns {"folder", "tables", "rows", "originals", "unpacked"}."""
    doc = case.summary(root)
    if not doc:
        raise core.HawkError("Read the case first: hawk case %s" % root)
    out = os.path.abspath(target or os.path.join(root, FOLDER))
    if os.path.isdir(out) and os.listdir(out):
        if not os.path.isfile(os.path.join(out, "ORIGINALS.csv")):
            raise core.HawkError("The folder holds other files. Choose an empty one: %s" % out)
        _clear(out)                           # only what an earlier run made
    os.makedirs(out, exist_ok=True)
    db = sqlite3.connect("file:%s?mode=ro" % _quote_path(os.path.join(root, case.FOLDER, "records.db")), uri=True)
    try:
        tables = _tables(db, out, say)
        timeline, rows = _timeline(db, out, say)
    finally:
        db.close()
    originals = _originals(root, out, case.store(root).files(), say)
    _page(out, tables, timeline, rows, originals, doc)
    return {"folder": out, "tables": len(tables), "rows": rows, "originals": len(originals), "unpacked": sum(1 for r in originals if r["at"].startswith("Originals/"))}


def _quote_path(path):
    path = os.path.abspath(path).replace("\\", "/")
    return "/".join(_quote(p) if not re.match(r"^[A-Za-z]:$", p) else p for p in ("/" + path if re.match(r"^[A-Za-z]:", path) else path).split("/"))


def _clear(out):
    def again(fn, path, _):
        os.chmod(path, 0o666)
        fn(path)
    for n in ("Originals", "Tables"):
        p = os.path.join(out, n)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, onerror=again)
    for n in os.listdir(out):
        if re.match(r"(Timeline|ORIGINALS)(_part\d+)?\.csv$|START-HERE\.html$", n):
            os.remove(os.path.join(out, n))
