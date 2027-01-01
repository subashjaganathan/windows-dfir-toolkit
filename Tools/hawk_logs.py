"""Search Windows and Linux logs for known attacks with the community Sigma rules. Offline, standard library only.

Reads .evtx files (own reader), audit.log, auth.log, secure, syslog, messages and cron logs, also as .gz,
from any tool that copied them: this toolkit, KAPE, Velociraptor, UAC or a mounted disk.
The rules come from hawk_rules.json.gz (see build_rules.py). Nothing in a log is ever run.
"""
import datetime
import gzip
import ipaddress
import json
import os
import re
import struct
import zlib
import sys
from urllib.parse import unquote_plus

HERE = os.path.dirname(os.path.abspath(__file__))
LEVELS = ("informational", "low", "medium", "high", "critical")
MAX_LINE = 20000


class LogError(Exception):
    pass


# ---- .evtx reader ---------------------------------------------------------

def _filetime(v):
    try:
        t = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v // 10)
        return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%07dZ" % (v % 10000000)
    except OverflowError:
        return ""


def _sid(b):
    if len(b) < 8 or len(b) < 8 + 4 * b[1]:
        return ""
    return "S-%d-%d%s" % (b[0], int.from_bytes(b[2:8], "big"), "".join("-%d" % x for x in struct.unpack_from("<%dI" % b[1], b, 8)))


def _guid(b):
    if len(b) != 16:
        return ""
    a, c, d = struct.unpack_from("<IHH", b)
    return "{%08X-%04X-%04X-%s-%s}" % (a, c, d, b[8:10].hex().upper(), b[10:].hex().upper())


_NUM = {3: "<b", 4: "<B", 5: "<h", 6: "<H", 7: "<i", 8: "<I", 9: "<q", 10: "<Q", 11: "<f", 12: "<d"}


class _Sub:
    __slots__ = ("i",)

    def __init__(self, i):
        self.i = i


class _Node:
    __slots__ = ("name", "attrs", "kids")

    def __init__(self, name):
        self.name, self.attrs, self.kids = name, [], []


class _Chunk:
    """One 64 KB block of an .evtx file. All offsets in it count from its start."""

    def __init__(self, data):
        self.d, self.names, self.templates = data, {}, {}

    def records(self):
        end = min(struct.unpack_from("<I", self.d, 48)[0], len(self.d))
        pos = 512
        while pos + 28 <= end:
            magic, size, number, when = struct.unpack_from("<IIQQ", self.d, pos)
            if magic != 0x2A2A or size < 28 or pos + size > len(self.d):
                yield None
                return
            try:
                yield number, when, self.fragment(pos + 24, pos + size - 4, 0)
            except (struct.error, IndexError, ValueError, RecursionError):
                yield None
            pos += size

    def name_at(self, off):
        if off not in self.names:
            n = struct.unpack_from("<H", self.d, off + 6)[0]
            self.names[off] = self.d[off + 8:off + 8 + 2 * n].decode("utf-16-le", "replace")
        return self.names[off]

    def _name(self, pos):
        off = struct.unpack_from("<I", self.d, pos)[0]
        name = self.name_at(off)
        pos += 4
        return name, pos + 10 + 2 * len(name.encode("utf-16-le")) // 2 if off == pos else pos

    def fragment(self, pos, end, depth):
        """The element tree of one piece of binary XML."""
        if depth > 16:
            raise ValueError("nested too deeply")
        if self.d[pos] == 0x0F:
            pos += 4
        if self.d[pos] & 0x3F == 0x0C:
            return self.instance(pos, depth)
        root = _Node("")
        self.content(pos, end, root, False)
        return self.fill(root.kids[0], []) if root.kids and isinstance(root.kids[0], _Node) else _Node("")

    def instance(self, pos, depth):
        off = struct.unpack_from("<I", self.d, pos + 6)[0]
        pos += 10
        size = struct.unpack_from("<I", self.d, off + 20)[0]
        if off == pos:
            pos += 24 + size
        if off not in self.templates:
            root = _Node("")
            start = off + 24
            self.content(start + 4 if self.d[start] == 0x0F else start, start + size, root, True)
            self.templates[off] = root.kids[0]
        count = struct.unpack_from("<I", self.d, pos)[0]
        pos += 4
        if count > 4096:
            raise ValueError("too many values")
        kinds = [struct.unpack_from("<HB", self.d, pos + 4 * i) for i in range(count)]
        pos += 4 * count
        values = []
        for n, kind in kinds:
            values.append(self.value(pos, n, kind, depth))
            pos += n
        return self.fill(self.templates[off], values)

    def value(self, pos, n, kind, depth):
        b = self.d[pos:pos + n]
        if len(b) != n:
            raise ValueError("cut off")
        if kind == 0 or not n:
            return None
        if kind == 0x21:
            return self.fragment(pos, pos + n, depth + 1)
        if kind & 0x80:
            base = kind & 0x7F
            if base == 1:
                return b.decode("utf-16-le", "replace").rstrip("\0").split("\0")
            width = {15: 16, 17: 8, 18: 16, 20: 4, 21: 8, 13: 4}.get(base) or (struct.calcsize(_NUM[base]) if base in _NUM else 0)
            return [self.scalar(b[i:i + width], base) for i in range(0, n, width)] if width else b.hex().upper()
        return self.scalar(b, kind)

    @staticmethod
    def scalar(b, kind):
        if kind == 1:
            return b.decode("utf-16-le", "replace").rstrip("\0")
        if kind == 2:
            return b.decode("cp1252", "replace").rstrip("\0")
        if kind in _NUM and len(b) == struct.calcsize(_NUM[kind]):
            return str(struct.unpack(_NUM[kind], b)[0])
        if kind == 13:
            return "true" if any(b) else "false"
        if kind == 15:
            return _guid(b)
        if kind == 17 and len(b) == 8:
            return _filetime(struct.unpack("<Q", b)[0])
        if kind == 18 and len(b) == 16:
            y, m, _, d, h, mi, s, ms = struct.unpack("<8H", b)
            return "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % (y, m, d, h, mi, s, ms)
        if kind == 19:
            return _sid(b)
        if kind in (16, 20, 21):
            return "0x%x" % int.from_bytes(b, "little")
        return b.hex().upper()

    def content(self, pos, end, node, in_template):
        """Read tokens from `pos` into `node`."""
        stack, attr = [node], None
        d = self.d
        while pos < end:
            t = d[pos] & 0x3F
            if t == 0:
                return
            if t == 1:
                more = d[pos] & 0x40
                pos += 7 if in_template else 5
                name, pos = self._name(pos)
                pos += 4 if more else 0
                new = _Node(name)
                stack[-1].kids.append(new)
                stack.append(new)
                attr = None
            elif t == 2:
                attr = None
                pos += 1
            elif t in (3, 4):
                stack.pop()
                attr = None
                pos += 1
                if len(stack) == 1:
                    return
            elif t == 5:
                n = struct.unpack_from("<H", d, pos + 2)[0]
                self.add(stack[-1], attr, d[pos + 4:pos + 4 + 2 * n].decode("utf-16-le", "replace"))
                pos += 4 + 2 * n
            elif t == 6:
                name, pos = self._name(pos + 1)
                attr = []
                stack[-1].attrs.append((name, attr))
            elif t == 7:
                n = struct.unpack_from("<H", d, pos + 1)[0]
                self.add(stack[-1], attr, d[pos + 3:pos + 3 + 2 * n].decode("utf-16-le", "replace"))
                pos += 3 + 2 * n
            elif t == 8:
                self.add(stack[-1], attr, chr(struct.unpack_from("<H", d, pos + 1)[0]))
                pos += 3
            elif t == 9:
                name, pos = self._name(pos + 1)
                self.add(stack[-1], attr, {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "apos": "'"}.get(name, ""))
            elif t in (13, 14):
                self.add(stack[-1], attr, _Sub(struct.unpack_from("<H", d, pos + 1)[0]))
                pos += 4
            elif t == 12:
                stack[-1].kids.append(self.instance(pos, 1))
                return
            else:
                raise ValueError("unknown token %d" % t)

    @staticmethod
    def add(node, attr, part):
        (node.kids if attr is None else attr).append(part)

    def fill(self, node, values):
        def one(part):
            if not isinstance(part, _Sub):
                return part
            return values[part.i] if part.i < len(values) else None

        out = _Node(node.name)
        out.attrs = [(n, "".join(v if isinstance(v, str) else " ".join(map(str, v)) if isinstance(v, list) else "" for v in map(one, p)))
                     for n, p in node.attrs]
        for k in node.kids:
            if isinstance(k, _Node):
                out.kids.append(self.fill(k, values))
            else:
                v = one(k)
                if isinstance(v, list):
                    out.kids.append(v)
                elif v is not None:
                    out.kids.append(v)
        return out


def _text(node):
    return "".join(k if isinstance(k, str) else ", ".join(map(str, k)) if isinstance(k, list) else "" for k in node.kids)


def flatten(event):
    """The fields of one event as name -> text."""
    f, loose, seen = {}, [], set()
    for part in event.kids:
        if not isinstance(part, _Node):
            continue
        if part.name == "System":
            for n in part.kids:
                if not isinstance(n, _Node):
                    continue
                a = dict(n.attrs)
                if n.name == "Provider":
                    f["Provider_Name"] = a.get("Name", "")
                elif n.name == "TimeCreated":
                    f["_time"] = a.get("SystemTime", "")
                elif n.name == "Security":
                    f["UserID"] = a.get("UserID", "")
                elif n.name == "Execution":
                    f["_pid"] = a.get("ProcessID", "")
                elif n.name not in ("Correlation",):
                    f[n.name] = _text(n)
        else:
            todo = [part]
            while todo:
                n = todo.pop(0)
                kids = [k for k in n.kids if isinstance(k, _Node)]
                if kids:
                    todo = kids + todo
                    continue
                a = dict(n.attrs)
                if n.name == "Data" and "Name" not in a:
                    loose.append(_text(n))
                elif n is not part:
                    name = a.get("Name") or n.name
                    if name not in seen and name not in ("EventID", "Channel", "Computer", "Provider_Name"):
                        seen.add(name)           # an event's own field wins over the header's
                        f[name] = _text(n)
    if loose:
        f["Data"] = ", ".join(loose)
    return f


def read_evtx(path, problems=None):
    """Every readable event of an .evtx file. Damaged records are counted in `problems`."""
    problems = problems if problems is not None else {}
    with (open(path, "rb") if isinstance(path, str) else path) as fh:
        if fh.read(8) != b"ElfFile\0":
            raise LogError("not an .evtx file")
        fh.seek(4096)
        while True:
            data = fh.read(65536)
            if len(data) < 512:
                return
            if not data.startswith(b"ElfChnk\0"):
                continue
            for r in _Chunk(data).records():
                if r is None:
                    problems["damaged records"] = problems.get("damaged records", 0) + 1
                    continue
                f = flatten(r[2])
                f.setdefault("EventRecordID", str(r[0]))
                f["_time"] = f.get("_time") or _filetime(r[1])
                yield f


# ---- Windows events that another system exported as JSON, one event per line -----

_EXTRA = {"port", "tags", "host", "@version", "@timestamp", "Message", "EventTime", "EventReceivedTime", "SourceModuleName", "SourceModuleType", "Severity", "SeverityValue",
          "OpcodeValue", "Opcode", "Category", "Keywords", "RecordNumber", "ProviderGuid", "ThreadID", "ExecutionProcessID", "AccountType", "ActivityID", "AccountName",
          "Domain", "Hostname", "SourceName", "Task", "Version", "UtcTime"}


def _clock(text):
    try:
        return datetime.datetime.strptime(str(text)[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _plain(v):
    if isinstance(v, dict):
        v = v.get("#text", v.get("value", ""))
    return ", ".join(map(str, v)) if isinstance(v, list) else "" if v is None else str(v)


def from_export(d):
    """One exported event with the field names of an .evtx file, or None when it is something else. Knows the forms of
    Winlogbeat (Elastic), NXLog and evtx_dump."""
    if not isinstance(d, dict):
        return None
    w, e = d.get("winlog"), d.get("Event")
    if isinstance(w, dict) and w.get("channel"):
        f = {k: _plain(v) for part in ("user_data", "event_data") for k, v in (w.get(part) or {}).items()}
        f.update({"Channel": w["channel"], "EventID": _plain(w.get("event_id")), "Computer": _plain(w.get("computer_name")), "Provider_Name": _plain(w.get("provider_name")),
                  "EventRecordID": _plain(w.get("record_id")), "_time": _plain(d.get("@timestamp"))})
        return f
    if isinstance(e, dict) and isinstance(e.get("System"), dict):
        s, f = e["System"], {}
        for part in (e.get("EventData"), e.get("UserData")):
            for k, v in part.items() if isinstance(part, dict) else ():
                f.update({a: _plain(b) for a, b in v.items() if a != "#attributes"} if isinstance(v, dict) and "#text" not in v else {k: _plain(v)})
        at = lambda k: (s.get(k) or {}).get("#attributes") or {} if isinstance(s.get(k), dict) else {}
        f.update({"Channel": _plain(s.get("Channel")), "EventID": _plain(s.get("EventID")), "Computer": _plain(s.get("Computer")), "Provider_Name": _plain(at("Provider").get("Name")),
                  "EventRecordID": _plain(s.get("EventRecordID")), "_time": _plain(at("TimeCreated").get("SystemTime"))})
        return f if f["Channel"] else None
    if not d.get("Channel") or "EventID" not in d or not (d.get("Hostname") or d.get("Computer")):
        return None
    f = {k: _plain(v) for k, v in d.items() if k not in _EXTRA}
    f["Channel"] = "Security" if f["Channel"] == "security" else f["Channel"]
    f["Computer"], f["EventRecordID"] = _plain(d.get("Hostname") or d.get("Computer")), _plain(d.get("RecordNumber") or d.get("EventRecordID"))
    f["Provider_Name"] = _plain(d.get("SourceName") or d.get("Provider_Name"))
    told = _plain(d.get("Message"))
    if d.get("UtcTime"):
        f["_time"] = _plain(d["UtcTime"])[:19].replace(" ", "T") + "Z"
    else:                                        # the time of the event has no zone; the two times of its arrival show how far it is from UTC
        made, came, utc = _clock(d.get("EventTime")), _clock(d.get("EventReceivedTime")), _clock(d.get("@timestamp"))
        if made and came and utc:
            made += datetime.timedelta(minutes=15 * round((utc - came).total_seconds() / 900.0))
        f["_time"] = made.strftime("%Y-%m-%dT%H:%M:%SZ") if made and came and utc else _plain(d.get("@timestamp") or d.get("EventTime") or d.get("TimeCreated"))
    if f["Channel"].endswith("Sysmon/Operational") and f["EventID"] in ("12", "13", "14"):
        m = re.search(r"EventType: (\w+)", told)  # the header's own EventType (INFO) took its place
        f["EventType"] = m.group(1) if m else ""
    else:
        f.pop("EventType", None)
    if "User" not in f and d.get("AccountName"):
        f["User"] = _plain(d["AccountName"])
    if told and not set(f) - {"Channel", "EventID", "Computer", "EventRecordID", "Provider_Name", "_time", "UserID", "User"}:
        f["Data"] = told                         # events without named fields, such as the old PowerShell log
    return f


def is_export(fh):
    """True when the first line of an open file is one exported Windows event."""
    try:
        line = fh.readline(4 << 20)
        return line.lstrip()[:1] == b"{" and from_export(json.loads(line.decode("utf-8-sig"))) is not None
    except (ValueError, OSError):
        return False
    finally:
        fh.seek(0)


def read_export(fh, problems=None):
    problems = problems if problems is not None else {}
    while True:
        line = fh.readline(16 << 20)
        if not line:
            return
        if line.strip():
            try:
                f = from_export(json.loads(line.decode("utf-8-sig", "replace"), strict=False))
            except (ValueError, AttributeError, TypeError):
                f = None
            if f:
                yield f
            else:
                problems["damaged records"] = problems.get("damaged records", 0) + 1


# ---- one field naming for all sources --------------------------------------

_4688 = {"NewProcessName": "Image", "ParentProcessName": "ParentImage", "NewProcessId": "ProcessId", "ProcessId": "ParentProcessId",
         "SubjectLogonId": "LogonId"}
_LABEL = {"S-1-16-4096": "Low", "S-1-16-8192": "Medium", "S-1-16-12288": "High", "S-1-16-16384": "System"}


def _defender(f):
    """The Defender log writes 'New Value' where rules say NewValue."""
    for k in ("New Value", "Old Value"):
        if k in f:
            f[k.replace(" ", "")] = f[k]
    return f


def same_names(f):
    """Give Security events the field names the rules use for Sysmon events."""
    eid = f.get("EventID")
    if f.get("Channel") != "Security" or eid not in ("4688", "4657", "5156"):
        return f
    f = dict(f)
    if eid == "4688":
        old = dict(f)
        for a, b in _4688.items():
            if a in old:
                f[b] = old[a]
        f["User"] = "%s\\%s" % (f.get("SubjectDomainName", ""), f.get("SubjectUserName", ""))
        f["IntegrityLevel"] = _LABEL.get(f.get("MandatoryLabel"), f.get("MandatoryLabel", ""))
    elif eid == "4657":
        key = re.sub(r"(?i)^\\REGISTRY\\MACHINE", "HKLM", f.get("ObjectName", ""))
        f["TargetObject"] = re.sub(r"(?i)^\\REGISTRY\\USER", "HKU", key) + "\\" + f.get("ObjectValueName", "")
        f["Details"], f["EventType"], f["Image"] = f.get("NewValue", ""), "SetValue", f.get("ProcessName", "")
    else:
        f["Image"], f["DestinationIp"], f["DestinationPort"] = f.get("Application", ""), f.get("DestAddress", ""), f.get("DestPort", "")
        f["SourceIp"], f["Initiated"] = f.get("SourceAddress", ""), "true" if f.get("Direction") == "%%14593" else "false"
    return f


# ---- Linux logs --------------------------------------------------------------

_AUDIT = re.compile(r"type=(\S+) msg=audit\((\d+)(?:\.\d+)?:(\d+)\):\s?(.*)", re.S)
_PAIR = re.compile(r"""([A-Za-z][\w-]*)=("[^"]*"|'[^']*'|\S+)""")
_MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def _iso(seconds):
    return datetime.datetime.fromtimestamp(int(seconds), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unhex(v):
    if v[:1] in "\"'":
        return v[1:-1]
    if len(v) >= 6 and len(v) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", v) and re.search("[A-F]|20|2F", v):
        raw = bytes.fromhex(v)
        text = raw.decode("utf-8", "replace").replace("\0", " ")
        if all(c.isprintable() or c in "\t\n " for c in text):
            return text
    return v


# Number of the system call -> argument that holds the open mode, or what the call does. The same table is in log_events.awk.
_CALLS = {"c000003e": "2:a1 257:a2 85:empty 76:empty 82:other 264:other 316:other 87:other 263:other 86:other 265:other 88:other 266:other 90:other 268:other 452:other 92:other 94:other 260:other 188:other 189:other",
          "c00000b7": "56:a2 45:empty 38:other 276:other 35:other 37:other 36:other 53:other 452:other 54:other 5:other 6:other",
          "40000003": "5:a1 295:a2 8:empty 92:empty 193:empty 38:other 302:other 353:other 10:other 301:other 9:other 303:other 83:other 304:other 15:other 306:other 182:other 212:other 298:other 226:other 227:other"}
_CALLS = {arch: dict(p.split(":") for p in text.split()) for arch, text in _CALLS.items()}


def _action(sc, nametype):
    """What a system call did to the file it names: read, write, append, empty, create, delete or change. Empty: not a file call."""
    what = _CALLS.get(sc.get("arch", ""), {}).get(sc.get("syscall", ""), "")
    if not what or sc.get("success") == "no":
        return ""
    if nametype in ("CREATE", "DELETE"):
        return nametype.lower()
    if what in ("other", "empty"):
        return "change" if what == "other" else what
    try:
        mode = int(sc.get(what, "0")[-4:], 16)
    except ValueError:
        return ""
    return "empty" if mode & 0x200 else "read" if not mode & 3 else "append" if mode & 0x400 else "write"


def _full(name, cwd):
    if not name or name.startswith("/") or not cwd.startswith("/"):
        return name
    return ("" if cwd == "/" else cwd) + "/" + (name[2:] if name.startswith("./") else name)


def read_audit(lines):
    """Each audit record, and each program start and new file put together from its records."""
    group, gid = {}, None

    def whole():
        sc, ex, out = group.get("SYSCALL"), group.get("EXECVE"), []
        if ex:
            args = [ex[k] for k in sorted((k for k in ex if re.fullmatch(r"a\d+", k)), key=lambda k: int(k[1:]))]
            out.append(("process_creation", {"CommandLine": " ".join(args), "Image": (sc or {}).get("exe") or (args[0] if args else ""),
                                             "User": (sc or {}).get("UID", "") or (sc or {}).get("uid", ""), "CurrentDirectory": group.get("CWD", {}).get("cwd", ""),
                                             "LogonId": (sc or {}).get("auid", ""), "ProcessId": (sc or {}).get("pid", ""), "ParentProcessId": (sc or {}).get("ppid", ""), "_time": ex["_time"], "Computer": ex.get("node", "")}))
        for p in group.get("PATHS", []):
            name = _full(p.get("name", ""), group.get("CWD", {}).get("cwd", ""))
            made = {"TargetFilename": name, "Image": (sc or {}).get("exe", ""), "_time": p["_time"], "Computer": p.get("node", "")}
            if p.get("nametype") == "CREATE":
                out.append(("file_event", made))
            did = _action(sc or {}, p["nametype"]) if not ex and p.get("nametype") in ("CREATE", "DELETE", "NORMAL") else ""
            if did:
                out.append(("file_access", dict(made, Action=did, User=(sc or {}).get("UID", "") or (sc or {}).get("uid", ""), LogonId=(sc or {}).get("auid", ""))))
        return out

    for line in lines:
        m = _AUDIT.search(line)
        if not m:
            continue
        kind, sec, number, rest = m.groups()
        f = {"type": kind, "_time": _iso(sec)}
        node = re.match(r"node=(\S+)", line)
        if node:
            f["node"] = f["Computer"] = node.group(1)
        inner = re.search(r"msg='([^']*)'", rest)
        for k, v in _PAIR.findall(rest.replace("\x1d", " ") + (" " + inner.group(1) if inner else "")):
            f.setdefault(k, _unhex(v) if k not in ("arch", "syscall", "items", "pid", "ppid", "success", "exit", "a0", "a1", "a2", "a3") or kind == "EXECVE" else v.strip('"'))
        if number != gid:
            for w in whole():
                yield w
            group, gid = {}, number
        if kind == "USER_CMD" and f.get("cmd"):
            f.pop("msg", None)
            yield "process_creation", {"CommandLine": f["cmd"], "Image": f["cmd"].split(" ")[0], "User": "root", "LogonId": f.get("auid", ""), "CurrentDirectory": f.get("cwd", ""), "_time": f["_time"], "Computer": f.get("node", "")}
        if kind == "PATH":
            group.setdefault("PATHS", []).append(f)
        elif kind == "EXECVE" and "EXECVE" in group:
            group["EXECVE"].update((k, v) for k, v in f.items() if k not in group["EXECVE"])
        else:
            group[kind] = f
        yield "auditd", f
    for w in whole():
        yield w


def read_text(lines, year):
    """Lines of auth.log, syslog and similar files."""
    for line in lines:
        f = {"_line": line, "Computer": ""}
        m = re.match(r"(\w{3})\s+(\d+) (\d\d:\d\d:\d\d) (\S+) ([^\s:\[]+)", line)
        if m and m.group(1) in _MONTHS:
            f["_time"], f["Computer"] = "%04d-%02d-%02dT%s" % (year, _MONTHS[m.group(1)], int(m.group(2)), m.group(3)), m.group(4)
            prog = m.group(5)
        else:
            m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S* (\S+) ([^\s:\[]+)", line)
            prog = m.group(3) if m else ""
            f["_time"], f["Computer"] = (m.group(1), m.group(2)) if m else ("", "")
        prog = prog.lower()
        kinds = ["syslog", "any"] + (["auth"] if re.search("ssh|sudo|su$|login|pkexec|polkit|useradd|passwd", prog) else [])
        kinds += [k for k in ("sshd", "sudo", "cron", "clamav", "vsftpd", "guacamole") if k[:4] in prog]
        if "sudo" in kinds:
            for k, v in re.findall(r"(\w+)=([^;]+?)(?= ;|$)", line):
                f.setdefault(k, v)
        yield kinds, f
        if f.get("COMMAND"):
            command = line[line.index("COMMAND=") + 8:].strip()
            yield ["process_creation"], {"CommandLine": command, "Image": command.split(" ")[0], "User": "root", "Computer": f["Computer"], "_time": f["_time"]}


# ---- rules -------------------------------------------------------------------

_ACCESS = re.compile(r'\[\d\d/[A-Z][a-z]{2}/\d{4}[^\]]*\] "([A-Z]{3,10}) (.*?)(?: HTTP/[\d.]+)?" (\d{3}) \S+(?: "([^"]*)" "((?:[^"\\]|\\.)*)")?')


def web_request(line):
    """One line of an Apache, Nginx or similar access log with the field names of IIS, or None."""
    m = _ACCESS.search(line)
    if not m:
        return None
    method, uri, status, referer, agent = m.groups()
    return {"cs-method": method, "cs-uri-stem": uri.split("?")[0], "cs-uri-query": uri, "sc-status": status, "cs-referer": referer or "", "cs-user-agent": agent or "",
            "c-ip": line.split(" ")[0], "_line": line}


def _web_time(line):
    m = re.search(r"\[(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d:\d\d:\d\d) ([+-])(\d\d)(\d\d)\]", line)
    if not m or m.group(2) not in _MONTHS:
        return ""
    t = _clock("%s-%02d-%s %s" % (m.group(3), _MONTHS[m.group(2)], m.group(1), m.group(4)))
    return (t - datetime.timedelta(minutes=int(m.group(5) + "1") * (int(m.group(6)) * 60 + int(m.group(7))))).strftime("%Y-%m-%dT%H:%M:%SZ") if t else ""


def web_row(row):
    """One row of an IIS log: rules expect the whole address in cs-uri-query."""
    f = dict(row, _line=" ".join("%s: %s" % x for x in row.items()))
    query = row.get("cs-uri-query") or ""
    f["cs-uri-query"] = (row.get("cs-uri-stem") or "") + ("?" + query if query else "")
    f["cs-user-agent"] = (row.get("cs(User-Agent)") or "").replace("+", " ")
    f["cs-referer"] = row.get("cs(Referer)") or ""
    return f


def _needed(code):
    """Groups of tests of which at least one each must be true, so that a rule can match at all."""
    stack = []
    for c in code:
        if isinstance(c, int):
            stack.append([(c,)])
        elif c == "!":
            stack[-1] = []
        else:
            b, a = stack.pop(), stack.pop()
            if c == "&":
                stack.append(a + [g for g in b if g not in a])
            else:
                stack.append([tuple(dict.fromkeys(min(a, key=len) + min(b, key=len)))] if a and b else [])
    return sorted(stack[0], key=len)


class Rules:
    def __init__(self, path=None, least="low"):
        path = path or os.path.join(HERE, "hawk_rules.json.gz")
        try:
            with gzip.open(path, "rb") as fh:
                doc = json.loads(fh.read(200 * 1024 * 1024).decode("utf-8"))
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            raise LogError("The rules file is missing or damaged. Copy the toolkit again. It cannot be read: %s" % exc)
        self.about = {k: doc.get(k) for k in ("source", "license", "commit", "date")}
        self.rules = [r for r in doc["rules"] if LEVELS.index(r["l"]) >= LEVELS.index(least)]
        self.leaves, known, numbers = [], {}, {}
        self.index, self.cache = {}, {}
        for r in self.rules:
            code = []
            for c in r["c"]:
                if isinstance(c, list):
                    key = json.dumps(c)
                    if key not in known:
                        known[key] = len(self.leaves)
                        self.leaves.append(self._test(*c))
                        if c[0] == "|" and c[1] == "EventID" and all(op == "q" for op, _ in c[2]):
                            numbers[known[key]] = {t for _, t in c[2]}
                    c = known[key]
                code.append(c)
            r["_c"], r["_need"] = code, _needed(code)
            only = next((numbers[g[0]] for g in r["_need"] if len(g) == 1 and g[0] in numbers), ())     # the event numbers it asks for
            for channel, ids in r["w"]:
                self.index.setdefault(channel.lower(), []).append((frozenset(map(str, ids or only)), r))

    @staticmethod
    def _test(how, field, tests):
        """One test as a function of (value, lower-case value, fields)."""
        if how == "n":
            return field, lambda v, s, f: v is None
        if how == "x":
            return field, lambda v, s, f: v is not None
        groups, checks = {}, []
        for op, text in tests:
            groups.setdefault(op, []).append(text)
        if how in "|r":
            for op, texts in groups.items():
                checks += [_check(op, texts)]
            return field, (checks[0] if len(checks) == 1 else lambda v, s, f: any(c(v, s, f) for c in checks))
        checks = [_check(op, [t]) for op, t in tests]
        return field, lambda v, s, f: all(c(v, s, f) for c in checks)

    def match(self, channel, f):
        """The rules that match one event."""
        eid = f.get("EventID", "")
        key = (channel, eid)
        rules = self.cache.get(key)
        if rules is None:
            rules = self.cache[key] = [r for ids, r in self.index.get(channel.lower(), ()) if not ids or eid in ids]
        if not rules:
            return []
        done, low, out = {}, {}, []
        leaves, full = self.leaves, {}

        def true(c):
            hit = done.get(c)
            if hit is None:
                field, test = leaves[c]
                if field:
                    v = f.get(field)
                else:
                    if not full:
                        full[""] = f.get("_line") or "\n".join(v for k, v in f.items() if k[0] != "_")
                    v = full[""]
                if v is not None and field not in low:
                    low[field] = v.lower()
                hit = done[c] = bool(test(v, low.get(field), f))
            return hit

        for r in rules:
            for group in r["_need"]:           # most rules end here, after one test
                for c in group:
                    hit = done.get(c)
                    if hit is None:
                        hit = true(c)
                    if hit:
                        break
                else:
                    break
            else:
                group = None
            if group is not None:
                continue
            stack = []
            for c in r["_c"]:
                if isinstance(c, int):
                    stack.append(true(c))
                elif c == "!":
                    stack[-1] = not stack[-1]
                else:
                    b = stack.pop()
                    stack[-1] = (stack[-1] and b) if c == "&" else (stack[-1] or b)
            if stack[0]:
                out.append(r)
        return out


def _number(v):
    try:
        return int(v, 0)
    except (ValueError, TypeError):
        return None


def _net(text):
    return ipaddress.ip_network(text, strict=False)


def _in_net(v, nets):
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return any(a.version == n.version and a in n for n in nets)


def _check(op, texts):
    low = [t.lower() for t in texts]
    if op == "q":
        only = frozenset(low)
        return lambda v, s, f: v is not None and (s in only or s.strip() in only)    # "NtLmSsp " in real logs
    if op == "c":
        return lambda v, s, f: v is not None and any(t in s for t in low)
    if op == "s":
        many = tuple(low)
        return lambda v, s, f: v is not None and s.startswith(many)
    if op == "e":
        many = tuple(low)
        return lambda v, s, f: v is not None and (s.endswith(many) or s.rstrip().endswith(many))      # "cmd.exe " in real logs
    if op == "Q":
        only = frozenset(texts)
        return lambda v, s, f: v in only
    if op == "C":
        return lambda v, s, f: v is not None and any(t in v for t in texts)
    if op == "S":
        return lambda v, s, f: v is not None and v.startswith(tuple(texts))
    if op == "E":
        return lambda v, s, f: v is not None and v.endswith(tuple(texts))
    if op in "rp":
        pats = [re.compile(t, (re.I if op == "r" else 0) | re.S) for t in texts]
        return lambda v, s, f: v is not None and any(p.search(v[:MAX_LINE]) for p in pats)
    if op == "a":
        return lambda v, s, f: v is not None
    if op == "n":
        return lambda v, s, f: v is None
    if op == "d":
        nets = [_net(t) for t in texts]
        return lambda v, s, f: v is not None and _in_net(v, nets)
    if op == "f":
        return lambda v, s, f: v is not None and any(s == (f.get(t) or "").lower() for t in texts)
    limit = int(texts[0])
    cmp = {">": lambda n: n > limit, "]": lambda n: n >= limit, "<": lambda n: n < limit, "[": lambda n: n <= limit}[op]

    def test(v, s, f):
        n = _number(v)
        return n is not None and cmp(n)
    return test


# ---- hunting -------------------------------------------------------------------

SHOW = ("CommandLine", "Image", "ParentImage", "User", "TargetObject", "Details", "TargetFilename", "Action", "ImageLoaded", "PipeName", "DestinationIp",
        "DestinationHostname", "QueryName", "ServiceName", "ImagePath", "TaskName", "TargetUserName", "SubjectUserName", "IpAddress",
        "WorkstationName", "ScriptBlockText", "TargetImage", "ShareName", "RelativeTargetName", "Threat Name", "Path", "exe", "name", "a0", "a1", "a2", "Data")


def _example(f):
    if "_line" in f:
        return f["_line"][:400]
    bits, left = [], 700
    for k in SHOW:
        v = f.get(k)
        if v and v != "-" and left > 0:
            v = re.sub(r"\s+", " ", v)[:min(300, left)]
            bits.append("%s: %s" % (k, v))
            left -= len(v)
    return "; ".join(bits)


def find_logs(paths):
    """Log files below the given paths, with their kind."""
    for path in paths:
        if os.path.isfile(path):
            names = [(os.path.dirname(path), [os.path.basename(path)])]
        elif os.path.isdir(path):
            names = ((root, sorted(files)) for root, dirs, files in os.walk(path) if not dirs.sort())
        else:
            raise LogError("Not found: %s" % path)
        for root, files in names:
            for n in files:
                low = n.lower()
                if low.endswith(".evtx"):
                    yield os.path.join(root, n), "evtx"
                elif low.endswith((".json", ".jsonl", ".ndjson")):
                    with open(os.path.join(root, n), "rb") as fh:
                        event = is_export(fh)
                    if event:
                        yield os.path.join(root, n), "export"
                elif re.match(r"(.*[_-])?audit\.log(\.\d+)?(\.gz)?$", low):
                    yield os.path.join(root, n), "audit"
                elif re.match(r"(.*[_-])?(auth\.log|secure|syslog|messages|cron|cron\.log|sudo\.log)([.-]\d+)?(\.gz)?$", low):
                    yield os.path.join(root, n), "text"
                elif re.match(r"(.*access(_log|\.log|[_.-].*\.log)|u_ex\d+\.log|access_log)([.-]\d+)?(\.gz)?$", low):
                    yield os.path.join(root, n), "web"


class Hunt:
    """Collects matches per computer and rule."""

    def __init__(self, rules):
        self.rules, self.hits, self.events, self.span, self.system = rules, {}, {}, {}, {}
        self.files, self.problems = [], {}
        self.names, self.tries = {}, {}

    def event(self, channels, f, system, ways=(), refused=False):
        host = f.get("Computer", "") or ""
        host = self.names.setdefault(host.lower(), host)          # PC1 and pc1 are one computer
        when = f.get("_time", "")
        self.events[host] = self.events.get(host, 0) + 1
        self.system[host] = system
        if when:
            a, b = self.span.get(host, (when, when))
            self.span[host] = (min(a, when), max(b, when))
        for channel in channels:
            found = self.rules.match(channel, f)
            for way in ways[1:]:
                found = found + [r for r in self.rules.match(channel, way) if r not in found]
            for r in found:
                if refused:
                    r = self.tries.setdefault(r["id"], dict(r, id=r["id"][:8] + "-refused", l="low", t=r["t"] + " - refused by the server"))
                h = self.hits.setdefault(host, {}).setdefault(r["id"], {"rule": r, "n": 0, "first": when, "last": when, "ex": [], "seen": set()})
                h["n"] += 1
                if when:
                    h["first"], h["last"] = min(h["first"] or when, when), max(h["last"], when)
                text = _example(f)
                if len(h["ex"]) < 5 and text not in h["seen"]:
                    h["seen"].add(text)
                    h["ex"].append({"Time": when, "Log": "%s, event %s, record %s" % (f["Channel"], f.get("EventID"), f.get("EventRecordID")) if "Channel" in f
                                    else channel.split(":")[-1] + " log", "Detail": text})

    def web(self, f, system):
        """A request to a web server, as it is written and with %20 and the like made readable. What the server refused
        (status 4xx) is an attempt: every server on the internet sees those all day."""
        ways = [f]
        if "%" in f["cs-uri-query"] or "+" in f["cs-uri-query"]:
            ways.append(dict(f, **{"cs-uri-query": unquote_plus(f["cs-uri-query"]), "cs-uri-stem": unquote_plus(f.get("cs-uri-stem", "")), "_line": unquote_plus(f["_line"])}))
        self.event(["webserver"], f, system, ways, str(f.get("sc-status", ""))[:1] == "4")

    def read(self, path, kind):
        if kind in ("evtx", "export"):
            with open(path, "rb") as fh:
                for f in (read_evtx if kind == "evtx" else read_export)(fh, self.problems):
                    self.event([f.get("Channel", "")], same_names(_defender(f)), "windows")
            return
        opener = gzip.open if path.lower().endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            lines = (line.rstrip("\n")[:MAX_LINE] for line in fh)
            if kind == "web":
                names = []
                for line in lines:
                    if line.startswith("#Fields:"):
                        names = line.split()[1:]
                    elif line[:1] != "#":
                        row = dict(zip(names, line.split(" "))) if names else {}
                        f = web_row(row) if row.get("cs-method") else web_request(line)
                        if f:
                            f["_time"] = row["date"] + "T" + row["time"] + "Z" if row.get("date") and row.get("time") else _web_time(line)
                            self.web(f, "windows" if names else "linux")
                return
            if kind == "audit":
                for what, f in read_audit(lines):
                    self.event(["linux:" + what] + (["linux:any"] if what == "auditd" else []), f, "linux")
            else:
                year = datetime.datetime.fromtimestamp(os.path.getmtime(path)).year
                for kinds, f in read_text(lines, year):
                    self.event(["linux:" + k for k in kinds], f, "linux")

    def run(self, paths, say=lambda s: None):
        for path, kind in find_logs(paths):
            say(path)
            try:
                self.read(path, kind)
                self.files.append(path)
            except (LogError, OSError, EOFError) as exc:
                self.problems["%s: %s" % (os.path.basename(path), exc)] = 1
        if not self.files:
            raise LogError("No log files that can be read were found there.")
        return self


def rows_of(hits):
    """Matches of one computer, worst first."""
    return sorted(hits.values(), key=lambda h: (-LEVELS.index(h["rule"]["l"]), h["first"], h["rule"]["t"]))


def _varied(found):
    """Linux: three different commands or lines. Windows: two kinds of events, because one long script is logged as one event."""
    if all(e["Artifact"].endswith(" log") for e in found):
        return len({e["Detail"] for e in found}) >= 3
    return len({e["Artifact"].split(", record")[0] for e in found}) >= 2


def cluster(rows):
    """One finding when three or more serious rules, for different techniques and in different
    kinds of events, first matched within one hour. (One long script alone can match many rules.)"""
    rows = sorted((r for r in rows if r["RuleLevel"] in ("high", "critical") and r["FirstSeenUtc"]), key=lambda r: (r["FirstSeenUtc"][:19], r["Title"]))
    times = [datetime.datetime.strptime(r["FirstSeenUtc"][:19], "%Y-%m-%dT%H:%M:%S") for r in rows]
    best = []
    for i, t in enumerate(times):
        near = [r for r, u in zip(rows[i:], times[i:]) if u - t <= datetime.timedelta(hours=1)]
        if len({k.split(".")[0] for r in near for k in r["MITRE"]}) >= 3 and len(near) >= 3 and len(near) > len(best) \
                and _varied([r["Evidence"][0] for r in near]):
            best = near
    if not best:
        return []
    techniques = sorted({k for r in best for k in r["MITRE"]})
    return [{"RuleId": "HAWK-LOG-1", "SigmaId": "", "Title": "Several different attack rules matched within one hour", "Severity": "HIGH", "RuleLevel": "critical",
             "Category": "Log rule", "Count": len(best), "FirstSeenUtc": best[0]["FirstSeenUtc"], "LastSeenUtc": best[-1]["FirstSeenUtc"], "MITRE": techniques,
             "Summary": "%d serious rules for %d techniques. One match can be normal work; this many together rarely is. A security test looks the same." % (len(best), len(techniques)),
             "Evidence": [{"Artifact": "log rule", "Detail": "%s %s" % (r["FirstSeenUtc"], r["Title"])} for r in best[:12]], "RuleAuthor": "Hawk project"}]


def documents(hunt, case="", version=""):
    """One evidence file per computer, in the form the reports of all three tools read."""
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for host in sorted(hunt.events):
        rows = []
        for h in rows_of(hunt.hits.get(host, {})):
            r = h["rule"]
            rows.append({"RuleId": "SIGMA-" + r["id"][:8], "SigmaId": r["id"], "Title": r["t"], "Severity": severity(r["l"]).upper(), "RuleLevel": r["l"],
                         "Category": "Log rule", "Count": h["n"], "FirstSeenUtc": h["first"], "LastSeenUtc": h["last"], "MITRE": r["k"],
                         "Summary": "%s on %s. %s" % ("Seen %d times" % h["n"] if h["n"] > 1 else "Seen once", host or "this machine",
                                                      "Could also be: %s." % r["f"].rstrip(".") if r["f"] else ""),
                         "Evidence": [{"Artifact": e["Log"], "Detail": "%s %s" % (e["Time"], e["Detail"])} for e in h["ex"]], "RuleAuthor": r["a"]})
        rows = cluster(rows) + rows
        a, b = hunt.span.get(host, ("", ""))
        yield host, {"ChainOfCustody": {"CaseNumber": case, "Hostname": host, "CollectedAt": now, "ToolVersion": version}, "ArtifactType": "LogRuleFindings",
                     "Limits": ["Community log rules: %d rules were checked on %d events%s. A match is a lead to check, not proof." % (
                         len(hunt.rules.rules), hunt.events[host], " from %s to %s" % (a[:10], b[:10]) if a else "")],
                     "Rules": dict(hunt.rules.about, Count=len(hunt.rules.rules)), "EventsRead": hunt.events[host], "FirstEventUtc": a, "LastEventUtc": b,
                     "Files": hunt.files, "Problems": ["%s (%d)" % p for p in hunt.problems.items()], "Findings": rows}


def quiet_json(doc):
    """JSON that an antivirus does not delete for the attacker commands quoted in it: same content, some characters written as \\uXXXX."""
    return re.sub(r"[(/'<>&|$;=]", lambda m: "\\u%04x" % ord(m.group()), json.dumps(doc, indent=1))


def severity(level):
    """One matching community rule is a lead, not proof: the level goes down one step."""
    return {"critical": "high", "high": "medium", "medium": "low"}.get(level, "info")


if __name__ == "__main__":
    h = Hunt(Rules(least=os.environ.get("LEAST", "low"))).run(sys.argv[1:])
    for host, d in documents(h):
        print("##", host, d["EventsRead"], len(d["Findings"]))
        for r in d["Findings"][:40]:
            print("  %-13s %5d  %s" % (r["RuleLevel"], r["Count"], r["Title"]))
    print(h.problems)
