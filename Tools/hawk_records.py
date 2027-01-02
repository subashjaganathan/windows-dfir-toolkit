"""Read every file of a case once and keep each record with its source in one searchable store.

Works on finished collections of the Windows and Linux toolkits and on logs from anywhere else (firewalls,
proxies, web servers, exports). Archives are read without unpacking them to disk. The evidence is never
changed: the result goes into its own folder. Every file is listed as read, read in part or not read, with
the reason. Standard library only, Python 3.6 or newer.
"""
import bz2
import csv
import codecs
import contextlib
import datetime
import email
import email.policy
import email.utils
import gzip
import hashlib
import io
import ipaddress
import json
import lzma
import os
import re
import shutil
import sqlite3
import struct
import tarfile
import tempfile
import time
import uuid
import zipfile
import zlib

ai = None                               # the hawk_ai module, set by hawk_core
HERE = os.path.dirname(os.path.abspath(__file__))
MAX_TEXT = 2000                         # characters kept of one record
MAX_MEMBER = 512 * 1024 * 1024          # one file inside an archive
MAX_ROWS = 12000000                     # records of one case
DAYS = 30                               # file times: every file changed so many days before the collection ...
PROGRAM_DAYS = 365                      # ... and new programs, scripts and archives so many
VERSION = "2"                           # of the store. A store of an older version is read again.
MAX_PARTS = 25                          # records of one text file without times
OWN_FOLDERS = ("Hawk_Case", "Hawk_Notes", "Hawk_View", "Hawk_Manual", "Hawk_Studies")
READ, PART, CLOSED = "read", "read in part", "not read"

# ---- times ------------------------------------------------------------------

_MONTH = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}
_ISO = re.compile(r"(\d{4})[-/](\d\d)[-/](\d\d)(?:T|,? )(\d\d):(\d\d)(?::(\d\d)(?:[.,]\d+)?)?\s?(Z|UTC|[+-]\d\d:?\d\d)?")
_SYSLOG = re.compile(r"(?:<\d+>)?([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) ")
_WEB = re.compile(r"\[(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d{4})\]")
_US = re.compile(r"(\d{1,2})/(\d{1,2})/(\d{4})(?:,? |-)(\d{1,2}):(\d\d):(\d\d)(?: ([AP]M))?")


_LAST_YEAR = str(datetime.date.today().year + 2)


def _utc(parts, zone, shift):
    """ISO text in UTC. `zone` is the one written in the log, `shift` the seconds to use when there is none."""
    try:
        t = datetime.datetime(*parts)
        if zone in ("Z", "UTC"):
            shift = 0
        elif zone:
            shift = (1 if zone[0] == "+" else -1) * (int(zone[1:3]) * 3600 + int(zone[-2:]) * 60)
        return (t - datetime.timedelta(seconds=shift)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return ""


def _epoch(v):
    try:
        v = float(v)
        while v > 1e11:                 # milliseconds, microseconds
            v /= 1000
        if not 3e8 < v < 4.2e9:
            return ""
        return (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=int(v))).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError, OverflowError):
        return ""


def _filetime(v):
    return _epoch(v / 1e7 - 11644473600) if v else ""


class Clock:
    """How to read the times of one source: the newest possible day, and the zone of times without one."""

    def __init__(self, latest="", shift=0):
        self.latest = latest or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.shift = shift

    def find(self, line):
        """(UTC time, True when the line itself names its zone) of the first time stamp near the start of a line."""
        head = line[:220]
        m = _ISO.search(head)
        if m:
            g = m.groups()
            return _utc([int(x or 0) for x in g[:6]], g[6], self.shift), bool(g[6])
        m = _WEB.search(line[:600])
        if m:
            d, mon, y, h, mi, s, z = m.groups()
            return _utc([int(y), _MONTH.get(mon.lower(), 1), int(d), int(h), int(mi), int(s)], z, 0), True
        m = _SYSLOG.match(head)
        if m and m.group(1).lower() in _MONTH:
            mon, d, h, mi, s = m.groups()
            year = int(self.latest[:4])
            t = _utc([year, _MONTH[mon.lower()], int(d), int(h), int(mi), int(s)], "", self.shift)
            if t[:10] > self.latest[:10]:                     # December lines in a file of January
                t = _utc([year - 1, _MONTH[mon.lower()], int(d), int(h), int(mi), int(s)], "", self.shift)
            return t, False
        m = _US.search(head)
        if m:
            mo, d, y, h, mi, s, half = m.groups()
            h = int(h) % 12 + (12 if half == "PM" else 0) if half else int(h)
            return _utc([int(y), int(mo), int(d), h, int(mi), int(s)], "", self.shift), False
        m = re.match(r"\s*(\d{10}(?:\.\d+)?|\d{13})\b", head)
        return (_epoch(m.group(1)), True) if m else ("", False)

    def value(self, v):
        """A time from a field of a table or JSON row."""
        if isinstance(v, bool) or v is None:
            return ""
        if isinstance(v, (int, float)):
            return _epoch(v)
        v = str(v).strip()
        m = re.match(r"/Date\((\d+)", v)
        if m or re.match(r"\d{10}(\.\d+)?$|\d{13}$", v):
            return _epoch(m.group(1) if m else v)
        return self.find(v)[0]


# ---- network records ----------------------------------------------------------

_IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
_ARROW = re.compile(_IP + r"[:/](\d{1,5})\s*(?:->|=>|→)\s*" + _IP + r"[:/](\d{1,5})")
_ASA = re.compile(r"(?:Teardown|Built) .*? for \S+?:" + _IP + r"/(\d+).*? to \S+?:" + _IP + r"/(\d+).*?bytes (\d+)")
_KV = re.compile(r"""([A-Za-z][\w.\-]*)=("[^"]*"|\S*)""")
_FIELD = {
    "src": "src srcip src_ip src-ip source_ip source_address source-address sourceip sourceaddress id.orig_h c-ip client_ip source local_address".split(),
    "dst": "dst dstip dst_ip dst-ip dest_ip destination_ip destination_address destination-address destinationip destinationaddress destip id.resp_h s-ip destination remote_address".split(),
    "sport": "spt srcport src_port src-port sport source_port sourceport id.orig_p".split(),
    "dport": "dpt dstport dst_port dst-port dport dest_port destination_port destinationport destport id.resp_p".split(),
    "out": "sentbyte bytes_sent sent_bytes bytes_out out_bytes orig_bytes orig_ip_bytes bytessent sentbytes cs-bytes".split(),
    "in": "rcvdbyte bytes_received received_bytes bytes_in in_bytes resp_bytes bytesreceived receivedbytes sc-bytes".split(),
    "all": "bytes totalbytes total_bytes".split(),
    "do": "action act disposition".split()}
_ALIAS = {name: k for k, names in _FIELD.items() for name in names}


def _ip(v):
    try:
        return str(ipaddress.ip_address(str(v).strip().strip('"[]')))
    except ValueError:
        return ""


def flow_of(fields):
    """Source, target and sizes when a row describes a network connection, otherwise None."""
    f = {}
    for k, v in fields.items():
        name = _ALIAS.get(re.sub(r"\s+", "_", str(k).strip().lower()))
        if name and name not in f and v not in (None, "", "-"):
            f[name] = str(v).strip().strip('"')
    a, b = _ip(f.get("src", "")), _ip(f.get("dst", ""))
    if not a or not b:
        return None
    num = lambda k: int(f[k]) if str(f.get(k, "")).isdigit() else 0
    return {"src": a, "dst": b, "sport": num("sport"), "dport": num("dport"), "out": num("out"), "in": num("in"), "all": num("all"), "do": f.get("do", "")}


def flow_in(line):
    """The same, from one line of text."""
    m = _ARROW.search(line)
    if m:
        a, sp, b, dp = m.groups()
        kv = {k.lower(): v for k, v in _KV.findall(line)}
        kv.update(src=a, spt=sp, dst=b, dpt=dp)
        word = re.search(r"\b(allow|accept|permit|deny|drop|block|reject)\w*\b", line, re.I)
        kv.setdefault("action", word.group(1) if word else "")
        return flow_of(kv)
    m = _ASA.search(line)
    if m:
        out, dp, ins, sp, n = m.groups()
        return flow_of({"src": ins, "spt": sp, "dst": out, "dpt": dp, "bytes": n})
    if re.search(r"\b(?:src|srcip|source_ip)=", line, re.I):
        return flow_of(dict(_KV.findall(line)))
    return None


# ---- logs that do not say whose they are, or of which year ----

_LOG_FOLDER = re.compile(r"(?i)^(.+?)/(?:var/log|logs?)/")
_DATED = re.compile(r"(?m)^(?:\W{0,2}\d{4}-\d\d-\d\d[T ]|\{|[\w.:\-]+ \S+ \S+ \[\d\d/|(?:node=\S+ )?type=\S+ msg=audit\()")
_NAMED = re.compile(r"(?m)^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d{1,2} [\d:]{8}|\d{4}-\d\d-\d\dT\S+) ([\w.\-]+) [\w./@\-]+(?:\(\w+\))?(?:\[\d+\])?:")


def _ends(fh, size):
    """The first and the last lines of a file, as text."""
    fh.seek(0)
    head = fh.read(16384)
    fh.seek(max(0, size - 16384))
    tail = fh.read(16384)
    fh.seek(0)
    return (b"" if b"\0" in head[:4096] else head).decode("utf-8", "replace"), (b"" if b"\0" in tail else tail).decode("utf-8", "replace")


def log_folders(root, skip=()):
    """Folders such as web01/var/log or web01/logs: {folder: (computer, newest day in logs that write the year)}.
    The logs of a web server or of the audit service name no computer; the system log beside them does."""
    clock, names, newest = Clock(), {}, {}
    for where, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in OWN_FOLDERS and os.path.join(where, d) not in skip and not os.path.islink(os.path.join(where, d))]
        for n in files:
            full = os.path.join(where, n)
            m = _LOG_FOLDER.match(os.path.relpath(full, root).replace(os.sep, "/"))
            folder = m.group(1) if m else ""
            try:
                with open(full, "rb") as fh:
                    parts = _ends(fh, os.path.getsize(full)) if os.path.isfile(full) else ("", "")
            except OSError:
                continue
            if folder:
                names.setdefault(folder, {})
            for part in parts:
                for x in _NAMED.findall(part) if folder else ():
                    names[folder][x] = names[folder].get(x, 0) + 1
                for line in [x for x in part.splitlines() if _DATED.match(x)][-20:]:
                    a = re.search(r"msg=audit\((\d{10})", line)
                    t = _epoch(a.group(1)) if a else clock.find(line)[0]
                    if t and t[:10] <= clock.latest[:10]:
                        newest[folder] = max(newest.get(folder, ""), t)
                        newest[""] = max(newest.get("", ""), t)
    plain = lambda s: re.sub(r"[^a-z0-9]", "", s.split(".")[0].lower())
    hosts = {}
    for folder, seen in names.items():
        last = folder.rsplit("/", 1)[-1]
        same = [x for x in seen if plain(x) == plain(last)]
        hosts[folder] = same[0] if same else next(iter(seen)) if len(seen) == 1 else ""
    # One folder carries the name of its computer: then the folders beside it do too.
    told = {f.rpartition("/")[0] for f, h in hosts.items() if h and plain(h) == plain(f.rsplit("/", 1)[-1])}
    for folder in hosts:
        if not hosts[folder] and folder.rpartition("/")[0] in told and len(names[folder]) < 2:
            hosts[folder] = folder.rsplit("/", 1)[-1].replace("_", "-")
    return {f: (hosts.get(f, ""), newest.get(f, "") or newest.get("", "")) for f in set(names) | {""}}


# ---- small binary formats --------------------------------------------------------

def _huffman(src, size):
    """Unpack XPRESS Huffman data (packed prefetch files). Pure Python, so only for small files."""
    out, pos = bytearray(), 0
    while len(out) < size:
        if pos + 256 > len(src):
            raise ValueError("cut off")
        lengths = []
        for b in src[pos:pos + 256]:
            lengths += (b & 15, b >> 4)
        pos += 256
        table, code = {}, 0
        for n in range(1, 16):
            for sym, k in enumerate(lengths):
                if k == n:
                    table[(n, code)] = sym
                    code += 1
            code <<= 1
        nxt = struct.unpack_from("<HH", src + b"\0\0\0\0", pos)
        bits, have, pos = (nxt[0] << 16) | nxt[1], 32, pos + 4
        goal = min(size, len(out) + 65536)

        def drop(n):
            nonlocal bits, have, pos
            bits = (bits << n) & 0xFFFFFFFF
            have -= n
            if have < 16:
                bits |= (struct.unpack_from("<H", src, pos)[0] if pos + 2 <= len(src) else 0) << (16 - have)
                have += 16
                pos += 2

        while len(out) < goal:
            for n in range(1, 16):
                sym = table.get((n, bits >> (32 - n)))
                if sym is not None:
                    break
            else:
                raise ValueError("damaged")
            drop(n)
            if sym < 256:
                out.append(sym)
                continue
            sym -= 256
            length, shift = sym & 15, sym >> 4
            if length == 15:
                length = src[pos] + 15
                pos += 1
                if length == 270:
                    length = struct.unpack_from("<H", src, pos)[0]
                    pos += 2
            dist = (1 << shift) + (bits >> (32 - shift) if shift else 0)
            if shift:
                drop(shift)
            if dist > len(out):
                raise ValueError("damaged")
            for _ in range(length + 3):
                out.append(out[-dist])
    return bytes(out[:size])


def read_prefetch(data):
    """Program name, run count, last run times and the folder it ran from."""
    if data[:3] == b"MAM":
        data = _huffman(data[8:], struct.unpack_from("<I", data, 4)[0])
    if data[4:8] != b"SCCA":
        raise ValueError("not a prefetch file")
    version = struct.unpack_from("<I", data)[0]
    name = data[16:76].decode("utf-16-le", "replace").split("\0")[0]
    noff, nsize = struct.unpack_from("<II", data, 100)
    files = [x for x in data[noff:noff + nsize].decode("utf-16-le", "replace").split("\0") if x]
    if version >= 26:
        times = [_filetime(t) for t in struct.unpack_from("<8Q", data, 128) if t]
        count = struct.unpack_from("<I", data, 200 if version >= 30 and struct.unpack_from("<I", data, 84)[0] == 296 else 208)[0]
    else:
        times = [_filetime(struct.unpack_from("<Q", data, 128 if version == 23 else 120)[0])]
        count = struct.unpack_from("<I", data, 152 if version == 23 else 144)[0]
    path = next((x for x in files if x.lower().endswith("\\" + name.lower())), name)
    return name, path, count, [t for t in times if t], files


def _marvin(data):
    """The checksum Windows uses in the journals of the registry."""
    lo, hi, mask = 0x7A4E55C5, 0x82EF4D88, 0xFFFFFFFF
    whole = len(data) // 4
    tail = int.from_bytes(data[whole * 4:] + b"\x80", "little")
    for v in struct.unpack_from("<%dI" % whole, data) + (tail, 0):
        lo = (lo + v) & mask
        hi ^= lo
        lo = ((lo << 20 | lo >> 12) + hi) & mask
        hi = (hi << 9 | hi >> 23) & mask ^ lo
        lo = ((lo << 27 | lo >> 5) + hi) & mask
        hi = (hi << 19 | hi >> 13) & mask
    return hi << 32 | lo


# ---- folders a person opened (shellbags) and files they chose ------------------------------

_PLACES = {"20d04fe0-3aea-1069-a2d8-08002b30309d": "This PC", "208d2c60-3aea-1069-a2d7-08002b30309d": "Network", "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
           "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel", "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel", "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
           "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries", "59031a47-3f72-44a7-89c5-5595fe6b30ee": "User folder", "679f85cb-0220-4080-b29b-5540cc05aab6": "Quick access",
           "f874310e-b6b7-47dc-bc84-b9e6b38f5903": "Home", "018d5c66-4533-4307-9b53-224de2ed1fe6": "OneDrive",
           "374de290-123f-4565-9164-39c4925e467b": "Downloads", "088e3905-0323-4b02-9826-5d99428e115f": "Downloads", "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
           "d3162b92-9365-467a-956b-92703aca08af": "Documents", "a8cdff1c-4878-43be-b5fd-f8091c1c60d0": "Documents", "24ad3ad4-a569-4530-98e1-ab02f9417aa8": "Pictures",
           "3add1653-eb32-4cb0-bbd7-dfa0abb5acca": "Pictures", "3dfdf296-dbec-4fb4-81d1-6a3438bcf4de": "Music", "1cf1260c-4dd0-4ebb-811f-33c572699fde": "Music",
           "f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a": "Videos", "a0953c92-50dc-43bf-be83-3742fed03c9c": "Videos", "0db7e03f-fc29-4dc6-9020-ff41b59e513a": "3D Objects",
           "871c5380-42a0-1069-a2ea-08002b30309d": "Internet Explorer"}


def _dos_time(v):
    day, hour = v & 0xFFFF, v >> 16
    try:
        t = datetime.datetime(1980 + (day >> 9), day >> 5 & 15, day & 31, hour >> 11, hour >> 5 & 63, min(59, (hour & 31) * 2))
    except ValueError:
        return ""
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def shell_item(b):
    """One step of a path as the Explorer keeps it: (name, kind, {created, changed, opened})."""
    kind = b[2] if len(b) > 2 else 0
    guid = lambda at: str(uuid.UUID(bytes_le=bytes(b[at:at + 16]))) if len(b) >= at + 16 else ""
    place = lambda g: _PLACES.get(g, "{%s}" % g if g else "?")
    text = lambda at: bytes(b[at:]).split(b"\0")[0].decode("cp1252", "replace")
    if kind == 0x1F:
        return place(guid(4)), "place", {}
    if kind & 0x70 == 0x20:
        return (text(3).rstrip("\\") if kind & 1 or 0x41 <= b[3] <= 0x5A else place(guid(4))), "drive", {}
    if kind & 0x70 == 0x40:
        return text(5), "network", {}
    if kind == 0x71:
        return place(guid(14)), "place", {}
    sig = bytes(b).find(b"\x04\0\xef\xbe")
    times, name = {}, ""
    if sig >= 4:
        version = struct.unpack_from("<H", b, sig - 2)[0]
        times = {"created": _dos_time(struct.unpack_from("<I", b, sig + 4)[0]), "opened": _dos_time(struct.unpack_from("<I", b, sig + 8)[0])}
        at = sig - 4 + (46 if version >= 9 else 42 if version == 8 else 38 if version == 7 else 20)
        name = bytes(b[at:at + (len(b) - at) // 2 * 2]).decode("utf-16-le", "replace").split("\0")[0]
    if kind & 0x70 == 0x30:
        times["changed"] = _dos_time(struct.unpack_from("<I", b, 8)[0])
        if not name:
            name = bytes(b[14:]).decode("utf-16-le", "replace").split("\0")[0] if kind & 4 else text(14)
        return name, "folder" if kind & 1 else "file", times
    if not name:                                                 # a phone, a folder inside a ZIP file, a web folder: take the longest text
        found = [m.group().decode("utf-16-le", "replace") for m in re.finditer(b"(?:[^\\x00-\\x1f]\\x00|[^\\x00][\\x01-\\x30]){3,}", bytes(b[4:]))]
        name = max(found, key=len) if found else "(unknown place, type 0x%02x)" % kind
    return name[:260], "other", times


def shell_path(b):
    """A whole path: items one after the other. Returns (path, last kind, times of the last)."""
    at, names, kind, times = 0, [], "", {}
    while at + 2 <= len(b) and len(names) < 64:
        size = struct.unpack_from("<H", b, at)[0]
        if size < 3 or at + size > len(b):
            break
        name, kind, times = shell_item(b[at:at + size])
        names.append(name)
        at += size
    return _joined(names), kind, times


def _joined(names):
    """This PC, C:, Users -> C:\\Users"""
    for i, n in enumerate(names):
        if re.match(r"^([A-Za-z]:$|\\\\)", n):
            names = names[i:]
            break
    out = ""
    for n in names:
        out = n if n.startswith("\\\\") and n.lower().startswith(out.lower()) else out + "\\" + n.lstrip("\\") if out else n
    return out


def _order(b):
    return [v for v in struct.unpack_from("<%dI" % (len(b or b"") // 4), b or b"") if v != 0xFFFFFFFF]


class Hive:
    """A small reader for saved registry files."""

    def __init__(self, data):
        if data[:4] != b"regf":
            raise ValueError("not a registry file")
        self.d = data
        self.root = struct.unpack_from("<I", data, 36)[0]
        self.unsaved = struct.unpack_from("<I", data, 4)[0] != struct.unpack_from("<I", data, 8)[0]
        self.replayed = 0

    def replay(self, logs):
        """Add what the journals (.LOG1, .LOG2) hold: changes that Windows had not written into the file yet. Only the copy in memory changes.
        Every entry carries two checksums; the first one that does not fit ends the list."""
        entries = {}
        for log in logs:
            pos = 512
            if log[:4] != b"regf":
                continue
            while log[pos:pos + 4] == b"HvLE" and pos + 40 <= len(log):
                size, _, number, bins, pages = struct.unpack_from("<5I", log, pos + 4)
                if size < 512 or size % 512 or pos + size > len(log) or 40 + pages * 8 > size:
                    break
                body, first = struct.unpack_from("<QQ", log, pos + 24)
                if _marvin(log[pos:pos + 32]) != first or _marvin(log[pos + 40:pos + size]) != body:
                    break
                entries.setdefault(number, log[pos:pos + size])
                pos += size
        number = struct.unpack_from("<I", self.d, 8)[0]
        if not self.unsaved or number not in entries:
            return 0
        d = bytearray(self.d)
        while number in entries:
            e = entries[number]
            bins, pages = struct.unpack_from("<II", e, 16)
            need, at = 4096 + bins, 40 + pages * 8
            if need > len(d) + (64 << 20):
                break
            if len(d) < need:
                d.extend(bytes(need - len(d)))
            for i in range(pages):
                to, n = struct.unpack_from("<II", e, 40 + i * 8)
                if at + n > len(e) or to + n > bins:
                    break
                d[4096 + to:4096 + to + n] = e[at:at + n]
                at += n
            self.replayed += 1
            number = (number + 1) & 0xFFFFFFFF
        self.d = bytes(d)
        return self.replayed

    def key(self, off):
        d, p = self.d, off + 4096 + 4
        if d[p:p + 2] != b"nk":
            raise ValueError("damaged")
        flags, when = struct.unpack_from("<HQ", d, p + 2)
        subs, _, lst, _, vals, vlst = struct.unpack_from("<6I", d, p + 20)
        n = struct.unpack_from("<H", d, p + 72)[0]
        name = d[p + 76:p + 76 + n].decode("latin-1" if flags & 0x20 else "utf-16-le", "replace")
        return {"name": name, "time": _filetime(when), "subs": subs, "list": lst, "vals": min(vals, 20000), "vlist": vlst}

    def children(self, key, depth=0):
        if not key["subs"] or key["list"] == 0xFFFFFFFF:
            return
        todo = [key["list"]]
        while todo and depth < 5000:
            depth += 1
            p = todo.pop(0) + 4096 + 4
            sig, n = self.d[p:p + 2], struct.unpack_from("<H", self.d, p + 2)[0]
            if sig == b"ri":
                todo += struct.unpack_from("<%dI" % n, self.d, p + 4)
            elif sig in (b"lf", b"lh", b"li"):
                step = 4 if sig == b"li" else 8
                for i in range(n):
                    try:
                        yield self.key(struct.unpack_from("<I", self.d, p + 4 + i * step)[0])
                    except (ValueError, struct.error):
                        continue

    def raw(self, key, most=1 << 20):
        """Name -> bytes of every value, also of long ones that are kept in pieces."""
        d, out = self.d, {}
        if not key["vals"] or key["vlist"] == 0xFFFFFFFF:
            return out
        for off in struct.unpack_from("<%dI" % key["vals"], d, key["vlist"] + 4100):
            p = off + 4100
            if d[p:p + 2] != b"vk":
                continue
            n, size, at, _, flags = struct.unpack_from("<HIIIH", d, p + 2)
            name = d[p + 20:p + 20 + n].decode("latin-1" if flags & 1 else "utf-16-le", "replace")
            if size & 0x80000000:
                out[name] = d[p + 8:p + 8 + (size & 7)]
            elif size > 16344 and d[at + 4100:at + 4102] == b"db":
                count, lst = struct.unpack_from("<HI", d, at + 4102)
                parts = struct.unpack_from("<%dI" % count, d, lst + 4100)
                out[name] = b"".join(d[x + 4100:x + 4100 + 16344] for x in parts)[:min(size, most)]
            else:
                out[name] = d[at + 4100:at + 4100 + min(size, most)]
        return out

    def values(self, key):
        d = self.d
        if not key["vals"] or key["vlist"] == 0xFFFFFFFF:
            return
        for off in struct.unpack_from("<%dI" % key["vals"], d, key["vlist"] + 4096 + 4):
            p = off + 4096 + 4
            if d[p:p + 2] != b"vk":
                continue
            n, size, at, kind, flags = struct.unpack_from("<HIIIH", d, p + 2)
            name = d[p + 20:p + 20 + n].decode("latin-1" if flags & 1 else "utf-16-le", "replace") or "(default)"
            raw = d[p + 8:p + 8 + (size & 7)] if size & 0x80000000 else d[at + 4100:at + 4100 + min(size, 16344)]
            if kind in (1, 2, 7):
                text = raw.decode("utf-16-le", "replace").rstrip("\0").replace("\0", " | ")
            elif kind == 4 and len(raw) >= 4:
                text = str(struct.unpack_from("<I", raw)[0])
            elif kind == 11 and len(raw) >= 8:
                text = str(struct.unpack_from("<Q", raw)[0])
            else:
                text = "(%d bytes)" % len(raw)
            yield name, text

    def find(self, path):
        """The keys at a path. `*` stands for every key at that level."""
        found = [("", self.key(self.root))]
        for part in path.split("\\"):
            nxt = []
            for where, k in found:
                for c in self.children(k):
                    if part == "*" or c["name"].lower() == part.lower():
                        nxt.append((where + "\\" + c["name"], c))
            found = nxt
        return found


# What to read from a saved registry file: places where programs start by themselves or where use leaves traces.
HIVE_KEYS = {
    "SOFTWARE": [r"Microsoft\Windows\CurrentVersion\Run", r"Microsoft\Windows\CurrentVersion\RunOnce", r"Microsoft\Windows\CurrentVersion\RunServices",
                 r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run", r"WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                 r"Microsoft\Windows NT\CurrentVersion\Winlogon", r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                 r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*", r"Microsoft\Windows NT\CurrentVersion\SilentProcessExit\*",
                 r"Microsoft\Windows NT\CurrentVersion\Windows", r"Microsoft\Active Setup\Installed Components\*", r"Policies\Microsoft\Windows Defender",
                 r"Policies\Microsoft\Windows Defender\Real-Time Protection", r"Microsoft\Windows Defender\Exclusions\*",
                 r"Microsoft\Windows\CurrentVersion\Uninstall\*", r"Microsoft\Windows NT\CurrentVersion\ProfileList\*", r"Microsoft\Windows NT\CurrentVersion"],
    "SYSTEM": [r"*\Services\*", r"*\Services\*\Parameters", r"*\Control\TimeZoneInformation", r"*\Control\ComputerName\ComputerName", r"*\Control\Lsa",
               r"*\Control\Session Manager", r"*\Control\Terminal Server", r"*\Enum\USBSTOR\*\*", r"*\Services\Tcpip\Parameters\Interfaces\*"],
    "NTUSER": [r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
               r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
               r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", r"Environment", r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
               r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths", r"Software\Microsoft\Terminal Server Client\Default",
               r"Software\Microsoft\Terminal Server Client\Servers\*", r"Software\Microsoft\Office\*\*\Security\Trusted Documents\TrustRecords",
               r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\*", r"Software\SimonTatham\PuTTY\SshHostKeys", r"Software\WinRAR\ArcHistory"]}

# Folders the Explorer showed, kept for years: also of drives that are no longer there.
BAGS = {"USRCLASS": [r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU", r"Local Settings\Software\Microsoft\Windows\ShellNoRoam\BagMRU"],
        "NTUSER": [r"Software\Microsoft\Windows\Shell\BagMRU", r"Software\Microsoft\Windows\ShellNoRoam\BagMRU"]}
HIVE_KEYS["USRCLASS"] = [r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\*", r"ms-settings\Shell\Open\command", r"mscfile\shell\open\command",
                         r"exefile\shell\open\command", r"Folder\shell\open\command", r"CLSID\*\InprocServer32", r"CLSID\*\LocalServer32"]

_UT_TYPE = {1: "run level", 2: "start of the computer", 6: "login prompt", 7: "logon", 8: "logoff"}


def read_utmp(data):
    """Rows of wtmp and btmp: (time, what, user, line, from)."""
    for p in range(0, len(data) - 383, 384):
        kind, _, _, line, _, user, host = struct.unpack_from("<hhi32s4s32s256s", data, p)
        sec = struct.unpack_from("<i", data, p + 340)[0]
        t = lambda b: b.split(b"\0")[0].decode("utf-8", "replace")
        if kind in _UT_TYPE and kind != 6 and _epoch(sec):
            yield _epoch(sec), _UT_TYPE[kind], t(user), t(line), t(host)


# ---- what a file is ----------------------------------------------------------------

_SECRET = re.compile(r"(?i)(^|[\\/])(g?shadow-?|sam|security|id_(rsa|dsa|ecdsa|ed25519)|login data( .*|-journal)?|key[34]\.db|logins\.json|\.credentials\.json|oauth_creds\.json|cookies(\.sqlite|\.db|-journal)?|ntds\.dit|.*\.(pem|key|pfx|p12|kdbx|ppk))$|\.codex[\\/]auth\.json$")
_HISTORY = re.compile(r"(?i)(\.|_)(bash|zsh|sh|ash|python|mysql|psql|sqlite|node_repl|lesshst)_?hist(ory)?$|fish_history$|(consolehost|ps)_?history.*\.txt$|(^|[\\/_.])history$")
_LOGNAME = re.compile(r"(?i)\.(log|err|out|trace)([.\-]\d+)*$|log\.txt$|[\\/]log[\\/]|(^|[\\/_])(auth|secure|syslog|messages|cron|maillog|daemon|kern|dmesg|user|debug|boot)[^\\/]*$")
_LINES = re.compile(r"(?i)crontab|[\\/]cron[^\\/]*[\\/]|[\\/]spool[\\/]cron|authorized_keys|known_hosts|sudoers|ld\.so\.preload|[\\/](passwd|group|hosts|fstab|resolv\.conf|environment|rc\.local|sshd?_config|profile|bashrc)$"
                    r"|\.(bashrc|profile|bash_profile|zshrc|bash_logout)$|\.(service|timer|socket|path|rules|desktop)$|[\\/](profile|init|modules-load|xinetd|pam|modprobe)\.d[\\/]")
# What the toolkits write themselves at the top of an evidence folder. Read as evidence it would count twice.
_OWN = re.compile(r"(?i)^(OPEN-RESULT|Report_\d|Timeline_|SUMMARY_|COLLECTION_|PATHS_|IOC_|IndicatorMatch|EvidenceVerification|Collector_Footprint|MasterRun_|Ransomware_|ir_report_)|_Execution\.log$|_log\.log$")
_LNK = b"L\0\0\0\x01\x14\x02\0"
_PROGRAM = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"dex\n")


_WHO = re.compile(r"(?i)(?:\b(?:failed|accepted) \S+ for (?:invalid user |illegal user )?|\b(?:invalid|for) user |\buser(?:name)?=|\bacct=|\bnew user: name=|\blogon as |\bsudo(?:\[\d+\])?:\s+(?=\S+ : ))\"?"
                  r"([A-Za-z_][\w.\\@$\-]*)")


def _hive_kind(name):
    n = os.path.basename(name.replace("\\", "/")).upper()
    for k in ("USRCLASS", "NTUSER", "SOFTWARE", "SYSTEM"):
        if k in n:
            return k
    return "NTUSER" if n.startswith("NTUSER") else ""


_IP_PORT = re.compile(r"^\[?(?:::ffff:)?([0-9a-fA-F.:*]+?)(?:%[\w.\-]+)?\]?:(\d+|\*)$")


def _wide(head):
    """Two bytes for each character, without the mark at the start (AnyDesk writes such logs)."""
    return len(head) >= 8 and head[1::2].count(0) > len(head) * 0.45 and head[::2].count(0) == 0


def _is_text(head):
    if not head:
        return False
    if head[:2] in (b"\xff\xfe", b"\xfe\xff") or _wide(head):
        return True
    if head.count(0) > len(head) / 100 or b"\0" in head[:64]:
        return False
    return sum(1 for b in head if b < 9 or 13 < b < 32) < len(head) / 50 + 1


def _decode(head):
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    return "utf-16-le" if _wide(head) else "utf-8-sig"


_CARRIER = re.compile(r"(?i)\.(exe|dll|sys|scr|com|pif|cpl|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|lnk|iso|img|jar|docm|xlsm|zip|7z|rar|sh|py|pl|php|jsp|jspx|asp|aspx|ashx|so|ko|elf|cgi|service|timer)$")
_HOME = re.compile(r"(?i)^(?:[a-z]:)?[\\/](?:users|home)[\\/]([^\\/]+)[\\/]")
_SHA = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
# Clean Windows programs that attackers use to do their work. Their hash says nothing about what they did.
_TOOLS = re.compile(r"(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|certutil|bitsadmin|wmic|psexec\w*|schtasks|reg|net1?|sc|vssadmin|bcdedit|wevtutil|python\w*|perl|bash|sh|dash|zsh|curl|wget|nc|ncat|socat|busybox)(\.exe)?\b")


def _owner_of(path):
    m = _HOME.match(path)
    return m.group(1) if m and m.group(1).lower() not in ("public", "default", "default user", "all users") else ""


def _pid(v):
    try:
        return int(str(v), 0)
    except ValueError:
        return 0


def _flat(v, limit=MAX_TEXT):
    """One row of a table as readable text: name: value; name: value."""
    out, left = [], limit
    todo = list(v.items()) if isinstance(v, dict) else [("", v)]
    while todo and left > 0:
        k, x = todo.pop(0)
        if x in (None, "", [], {}, "-"):
            continue
        if isinstance(x, dict):
            todo = [("%s.%s" % (k, a) if k else str(a), b) for a, b in x.items()] + todo
            continue
        if isinstance(x, list):
            x = ", ".join(str(i) if not isinstance(i, (dict, list)) else json.dumps(i, ensure_ascii=False) for i in x[:50])
        s = re.sub(r"[\r\n\t]+", " ", str(x))[:left]
        out.append("%s: %s" % (k, s) if k else s)
        left -= len(out[-1]) + 2
    return "; ".join(out)[:limit]


_TIME_KEYS = re.compile(r"(?i)(time|date|when|created|stamp|start|last|first|modified|seen)")
_BEST_TIME = ("event_time", "_time", "TimeCreated", "TimeGenerated", "StartTime", "CreationTime", "CreationDate", "FirstSeenUtc", "timestamp", "@timestamp", "ts", "time", "Date", "date")
_USER_KEYS = ("TargetUserName", "SubjectUserName", "User", "UserName", "user", "username", "Owner", "acct", "account", "Username", "suser")


def _row_time(row, clock):
    for k in _BEST_TIME:
        if row.get(k):
            t = clock.value(row[k])
            if t:
                return t
    if row.get("date") and row.get("time"):
        return clock.value("%s %s" % (row["date"], row["time"]))
    for k, v in row.items():
        if v and isinstance(v, str) and _TIME_KEYS.search(str(k)) and not re.search(r"(?i)collect|scan", str(k)):
            t = clock.value(v)
            if t:
                return t
    return ""


def _row_user(row):
    for k in _USER_KEYS:
        v = row.get(k)
        if isinstance(v, str) and v and v != "-" and len(v) < 120:
            return v
    return ""


# ---- the store ------------------------------------------------------------------------

_TABLE = """
CREATE TABLE records(id INTEGER PRIMARY KEY, host TEXT, time TEXT, kind TEXT, user TEXT, file INTEGER, pos TEXT, text TEXT, src TEXT, dst TEXT, dport INTEGER, sport INTEGER, sent INTEGER, sure INTEGER, label TEXT, sha TEXT);
CREATE TABLE programs(record INTEGER, host TEXT, seen TEXT, pid INTEGER, parent INTEGER, parent_name TEXT, name TEXT, path TEXT, command TEXT, user TEXT, started TEXT, sha TEXT, signed TEXT);
CREATE TABLE sockets(record INTEGER, host TEXT, pid INTEGER, name TEXT, time TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, state TEXT);
CREATE TABLE files(id INTEGER PRIMARY KEY, path TEXT, host TEXT, size INTEGER, sha256 TEXT, kind TEXT, status TEXT, records INTEGER, reason TEXT);
CREATE TABLE about(name TEXT PRIMARY KEY, value TEXT);
"""


class Reader:
    """Reads the files of a case into `db`. `hunt` also gets every log event, for the community attack rules."""

    def __init__(self, db, logs, hunt=None, say=lambda s: None, days=DAYS):
        self.db, self.logs, self.hunt, self.say, self.days = db, logs, hunt, say, days
        self.programs, self.sockets = [], []
        self.rows, self.count, self.full = [], 0, False
        self.host, self.clock, self.file, self.n = "", Clock(), 0, 0
        self.known_hosts = {}
        self.done_by_tool = set()
        self.places, self.guess = {}, False                     # log_folders(), and True when the computer comes from there

    # -- output
    def add(self, kind, text, time="", user="", pos="", flow=None, host=None, sure=True, label="", sha=""):
        """One record. `label`: the kind of thing within its kind, to fold equal ones. `sha`: set when the record is about a file and nothing else."""
        if self.count >= MAX_ROWS:
            self.full = True
            return
        self.count += 1
        self.n += 1
        if user.isdigit() or user[:1] == "{":                   # a number or an ID, no name
            user = ""
        if time and not "1990" <= time[:4] <= _LAST_YEAR:       # an empty field, or a number that is no time
            time = ""
        f = flow or {}
        self.rows.append((self.count, self.host if host is None else host, time, kind, user[:120], self.file, str(pos), text[:MAX_TEXT],
                          f.get("src", ""), f.get("dst", ""), f.get("dport", 0), f.get("sport", 0), f.get("out") or f.get("all") or 0, int(sure), label[:80], sha.lower()))
        if len(self.rows) >= 5000:
            self.flush()

    def flush(self):
        self.db.executemany("INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", self.rows)
        self.db.executemany("INSERT INTO programs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", self.programs)
        self.db.executemany("INSERT INTO sockets VALUES(?,?,?,?,?,?,?,?,?,?)", self.sockets)
        self.rows, self.programs, self.sockets = [], [], []

    def program(self, seen, pid, parent, name, path="", command="", user="", started="", sha="", signed="", parent_name="", host=None):
        """A program that ran, belonging to the record added last. `seen`: "running" at the collection, or "started" for a log entry."""
        if pid and name:
            self.programs.append((self.count, self.host if host is None else host, seen, pid, parent, parent_name, name, path, command[:MAX_TEXT], user, started, sha.lower(), signed))

    def socket(self, pid, name, time, src, sport, dst, dport, state="", host=None):
        if pid:
            self.sockets.append((self.count, self.host if host is None else host, pid, name, time, src, sport, dst, dport, state))

    # -- walking
    def folder(self, path, base, host, clock, skip=()):
        """Read every file below `path` as evidence of `host`."""
        for root, dirs, files in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in OWN_FOLDERS and os.path.join(root, d) not in skip and not os.path.islink(os.path.join(root, d)))
            for n in sorted(files):
                full = os.path.join(root, n)
                inner = os.path.relpath(full, path).split(os.sep)
                if host and re.match(r"(?i)Evidence_Package_.*\.zip$", n) and len(inner) == 1:
                    self.listed(os.path.relpath(full, base).replace(os.sep, "/"), host, os.path.getsize(full), "", "sealed copy", READ, 0, "The sealed copy of this folder. The same files are read from the folder itself.")
                    continue
                if host and _OWN.search(inner[0]) and not re.search(r"(?i)\.body(\.gz)?$", n):
                    self.listed(os.path.relpath(full, base).replace(os.sep, "/"), host, os.path.getsize(full), "", "result of the tool", READ, 0, "A report or log of the tool itself, not evidence.")
                    continue
                self.disk(full, os.path.relpath(full, base).replace(os.sep, "/"), host, clock)

    def disk(self, full, shown, host, clock):
        if os.path.islink(full) or not os.path.isfile(full):
            self.listed(shown, host, 0, "", "link or pipe", CLOSED, 0, "A link or pipe in an evidence folder is not followed.")
            return
        size = os.path.getsize(full)
        try:
            with open(full, "rb") as fh:
                self.one(fh, shown, size, host, clock, os.path.getmtime(full), 0, full)
        except OSError as exc:
            self.listed(shown, host, size, "", "", CLOSED, 0, "Could not be opened: %s" % exc.strerror)

    def listed(self, shown, host, size, sha, kind, status, records, reason):
        self.db.execute("INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?)", (self.file or None, shown, host, size, sha, kind, status, records, reason))
        self.file = 0

    def one(self, fh, shown, size, host, clock, mtime, depth, full=""):
        """Read one file, on disk or in an archive, and write down what happened to it."""
        low = shown.lower()
        name = low.rsplit("/", 1)[-1]
        if name.endswith((".hash.json", ".sha256")) or name.startswith(("evidence_manifest", "sha256sums", "manifest")) or name in ("_collection_progress.state",):
            self.listed(shown, host, size, "", "checksum list", READ, 0, "Used to prove that files did not change. It holds no evidence.")
            return
        if _SECRET.search(shown):
            self.listed(shown, host, size, "", "passwords or keys", CLOSED, 0, "Holds passwords or keys. It is left closed on purpose.")
            return
        head = fh.read(4096)
        fh.seek(0)
        if not size or not head:
            self.listed(shown, host, size, "", "", READ, 0, "The file is empty.")
            return
        # Archives: their files are read one by one.
        if depth < 3 and self.archive(fh, head, shown, size, host, clock, depth):
            return
        packed = None
        if head[:2] == b"\x1f\x8b" and re.search(r"\.(body|tsv)\.gz$", name):       # long lists are read line by line
            fh = gzip.GzipFile(fileobj=fh)
            head = fh.read(4096)
            fh.seek(0)
        elif head[:2] == b"\x1f\x8b":
            packed = gzip.GzipFile(fileobj=fh)
        elif head[:3] == b"BZh":
            packed = bz2.BZ2File(fh)
        elif head[:6] == b"\xfd7zXZ\0":
            packed = lzma.LZMAFile(fh)
        if packed is not None and depth < 3:
            try:
                data = packed.read(MAX_MEMBER)
            except (OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
                self.listed(shown, host, size, "", "packed file", CLOSED, 0, "Damaged: %s" % exc)
                return
            self.one(io.BytesIO(data), re.sub(r"(?i)\.(gz|bz2|xz)$", "", shown), len(data), host, clock, mtime, depth + 1)
            return
        self.file = self.db.execute("SELECT coalesce(max(id),0)+1 FROM files").fetchone()[0]
        m = _LOG_FOLDER.match(shown) if not host else None
        near, dated = self.places.get(m.group(1) if m else "", ("", "")) if self.places and not host else ("", "")
        self.host, self.n, self.guess = host or (self.same_host(near) if near else ""), 0, bool(near)
        host = self.host
        self.clock = Clock(min(clock.latest, _epoch(mtime) or clock.latest), clock.shift)
        self.year(fh, size if packed is None else 0, mtime, dated)
        status, reason, kind = READ, "", ""
        try:
            kind, status, reason = self.content(fh, head, shown, size, full)
        except (ValueError, KeyError, IndexError, TypeError, struct.error, RecursionError, OSError, EOFError, sqlite3.Error, self.logs.LogError) as exc:
            status, reason = (PART if self.n else CLOSED), "Stopped at damaged or unexpected content (%s)." % (str(exc)[:120] or type(exc).__name__)
        if self.full:
            status, reason = PART, "The limit of %d records for one case was reached." % MAX_ROWS
        self.listed(shown, host, size, "", kind or "unknown", status, self.n, reason)

    def year(self, fh, size, mtime, dated):
        """A system log names no year. Normally the last change of the file tells it. A copy of an old log was changed
        when it was copied: then the logs beside it that write the year decide."""
        if not dated or not size:
            return
        last = next((x for x in reversed(_ends(fh, size)[1].splitlines()) if _SYSLOG.match(x)), "")
        t = self.clock.find(last)[0] if last else ""
        if not t or abs(_seconds(t) - mtime) < 2 * 86400:
            return
        near = min(("%d%s" % (y, t[4:]) for y in range(int(dated[:4]) - 1, int(dated[:4]) + 2)), key=lambda x: abs(_seconds(x) - _seconds(dated)))
        if near < t and abs(_seconds(near) - _seconds(dated)) < 60 * 86400:
            self.clock = Clock(_epoch(_seconds(near) + 86400), self.clock.shift)

    def archive(self, fh, head, shown, size, host, clock, depth):
        """True when this was an archive and its files were read."""
        n = bad = 0
        try:
            if head[:4] == b"PK\x03\x04" and not re.search(r"(?i)\.(docx|xlsx|pptx|docm|xlsm|jar|apk|odt|ods|xpi|crx)$", shown):
                with zipfile.ZipFile(fh) as z:
                    for i in z.infolist():
                        if i.is_dir():
                            continue
                        n += 1
                        if i.flag_bits & 1:
                            self.listed(shown + "!" + i.filename, host, i.file_size, "", "", CLOSED, 0, "Protected with a password.")
                            continue
                        if i.file_size > MAX_MEMBER:
                            self.listed(shown + "!" + i.filename, host, i.file_size, "", "", CLOSED, 0, "Larger than 512 MB inside an archive. Unpack it and run again.")
                            continue
                        when = _utc(list(i.date_time), "Z", 0) if i.date_time[0] > 1980 else ""
                        self.one(io.BytesIO(z.read(i)), shown + "!" + i.filename, i.file_size, host, clock, _seconds(when), depth + 1)
                self.listed(shown, host, size, "", "archive", READ, 0, "%d files inside, listed one by one." % n)
                return True
            packed = head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\0"
            if not (head[257:262] == b"ustar" or packed and re.search(r"(?i)\.(tar\.\w+|tgz|tbz2?|txz)$", shown)):
                return False
            with tarfile.open(fileobj=fh, mode="r|*") as t:
                for m in t:
                    if not m.isfile():
                        continue
                    n += 1
                    if m.size > MAX_MEMBER:
                        self.listed(shown + "!" + m.name, host, m.size, "", "", CLOSED, 0, "Larger than 512 MB inside an archive. Unpack it and run again.")
                        continue
                    src = t.extractfile(m)
                    self.one(io.BytesIO(src.read() if src else b""), shown + "!" + m.name, m.size, host, clock, m.mtime, depth + 1)
        except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError, zlib.error, lzma.LZMAError, RuntimeError, NotImplementedError) as exc:
            self.listed(shown, host, size, "", "archive", PART if n else CLOSED, 0, "Damaged or unknown packing after %d files: %s" % (n, str(exc)[:120]))
            return True
        self.listed(shown, host, size, "", "archive", READ, 0, "%d files inside, listed one by one." % n)
        return True

    # -- one kind of content after the other
    def content(self, fh, head, shown, size, full):
        low = shown.lower()
        name = low.rsplit("/", 1)[-1]
        if head[:8] == b"ElfFile\0":
            return self.evtx(fh)
        if re.search(r"\.(dat|hve|hiv)\.log\d$", name):
            return "registry journal", READ, "The newest changes of the registry. They are read together with the registry file they belong to."
        if head[:4] == b"regf":
            kind = _hive_kind(name)
            if not kind:
                return "registry", CLOSED, "This part of the registry holds nothing this reader looks for."
            h = Hive(fh.read(MAX_MEMBER))
            logs = []
            for end in (".LOG1", ".LOG2", ".log1", ".log2") if full and h.unsaved else ():
                with contextlib.suppress(OSError):
                    with open(full + end, "rb") as more:
                        logs.append(more.read(MAX_MEMBER))
            h.replay(logs)
            own = re.search(r"(?i)(?:^|/)(?:ntuser|usrclass)_([^/]+)\.dat$|(?:^|/)users/([^/]+)/", shown.replace("\\", "/"))     # the name the collection gives the copy
            self.person = (own.group(1) or own.group(2)) if own else ""
            return self.hive(h, kind)
        if head[:3] == b"MAM" or head[4:8] == b"SCCA":
            program, path, count, times, files = read_prefetch(fh.read(32 * 1024 * 1024))
            for t in times or [""]:
                self.add("program start", "%s started, %d starts in all; path: %s" % (program, count, path), t, pos="prefetch")
            return "program starts (prefetch)", READ, ""
        if head[:16] == b"SQLite format 3\0":
            return self.browser(fh, name, full)
        if head[:8] == _LNK:
            return self.shortcut(fh.read(1 << 20), shown)
        if name.endswith((".customdestinations-ms", ".automaticdestinations-ms")):
            return self.jump_list(fh.read(1 << 26), shown)
        if name.startswith("$i") and "$recycle.bin" in low and head[0] in (1, 2):
            version, old, gone = struct.unpack_from("<QQQ", head)
            path = head[28:] if version == 2 else head[24:]
            self.add("deleted file", "deleted: %s (%s), kept as %s" % (path.decode("utf-16-le", "replace").split("\0")[0], size_text(old), shown.rsplit("/", 1)[-1].replace("$I", "$R")), _filetime(gone))
            return "recycle bin entry", READ, ""
        if "/cryptneturlcache/metadata/" in low and len(head) > 118:
            self.add("web page", "downloaded by Windows (certificates, or certutil): " + head[116:].decode("utf-16-le", "replace").split("\0")[0], _filetime(struct.unpack_from("<Q", head, 16)[0]))
            return "download record", READ, ""
        if "/cryptneturlcache/content/" in low:
            return "downloaded content", CLOSED, "Its address and time are in the MetaData folder, which is read."
        if name.endswith(".suspect"):
            return "program", CLOSED, "A copy of a suspicious file. Check it with the malware scanner."
        if head[:4] in (b"PK\x03\x04", b"\xd0\xcf\x11\xe0", b"%PDF"):
            return "document or package", CLOSED, "Check it with the malware scanner."
        if name.endswith((".png", ".jpg", ".jpeg", ".gif", ".ico", ".mp4", ".mov", ".mp3", ".wav", ".webp", ".heic")):
            return "picture, film or sound", CLOSED, "Not read. Its name and size are in the list."
        if re.search(r"(^|[/_])[wb]tmp([.\-_]\d*)?$", low) and size % 384 == 0:
            failed = "btmp" in name
            for i, (t, what, user, line, src) in enumerate(read_utmp(fh.read(MAX_MEMBER))):
                self.add("logon", "%s user %s on %s%s" % ("Failed logon," if failed else what.capitalize() + ",", user or "-", line, " from " + src if src else ""), t, user, i + 1,
                         {"src": _ip(src)} if _ip(src) else None)
            return "logons (%s)" % ("btmp" if failed else "wtmp"), READ, ""
        if head[:8] == b"LPKSHHRH":
            return "system journal", CLOSED, "Binary journal. The collector exports it as text (journal_export), and that is read."
        if head[:4] in (b"FILE", b"BAAD") or "usnjrnl" in low:
            return "file table", CLOSED, "Read during the collection; the result is in Program_History." if self.has("ProgramHistory") else "Run Analyze-Evidence.ps1 on Windows to read it."
        if size >= 64 << 20 and re.search(r"\.(raw|dmp|mem|vmem|lime|aff4)$", low):       # some start like a program
            return "memory copy", CLOSED, "`hawk case` and `hawk memory FILE` read it with Volatility."
        if head[:4] in _PROGRAM or head[:2] == b"MZ":
            return "program", CLOSED, "A program file. Check it with the malware scanner."
        if re.search(r"\.(raw|dmp|mem|vmem|lime|aff4)$", low):
            return "memory copy", CLOSED, "Use: hawk memory FILE"
        if re.search(r"\.(img|dd|e01|vhdx?|vmdk|qcow2)$", low):
            return "disk image", CLOSED, "Mount the image read-only and give the folder."
        if not _is_text(head):
            return "other binary file", CLOSED, "No reader for this kind of file."
        code = _decode(head)
        if re.search(r"\.body(\.gz)?$", name) or re.match(rb"[0-9a-f]+\|[^|\n]+\|[^|]*\|[^|]*\|\d+\|\d+\|\d+\|-?\d+\|-?\d+\|-?\d+\|-?\d+\r?\n", head):
            return self.file_times(io.TextIOWrapper(fh, encoding="utf-8", errors="replace", newline="\n"))
        if head.startswith(b"time\twhat\tpath\tpath_before"):
            return self.file_changes(io.TextIOWrapper(fh, encoding="utf-8", errors="replace", newline="\n"))
        if head.startswith(b"time\tkey\n"):
            return self.key_times(io.TextIOWrapper(fh, encoding="utf-8", errors="replace", newline="\n"))
        if head.lstrip()[:1] == b"{" and self.logs and self.logs.is_export(fh):
            return self.evtx(fh, True)
        if ai.kind(shown):
            return self.assistant(ai.kind(shown), fh, code, shown)
        if name.endswith((".json", ".jsonl", ".ndjson")) or head.lstrip()[:1] in (b"{", b"["):
            try:
                return self.json(fh, code, size, name)
            except ValueError:
                fh.seek(0)
                self.n = 0
        if name.endswith(".eml") or len({x.lower() for x in _MAIL_HEAD.findall(head[:20000])}) >= 4 and _MAIL_HEAD.match(head):
            return self.mail(fh)
        text = io.TextIOWrapper(fh, encoding=code, errors="replace", newline=None)
        try:
            return self.text(text, head.decode(code, "replace"), low, name, size)
        finally:
            text.detach()

    # -- the long lists with a time for everything
    def since(self, days):
        return _seconds(self.clock.latest) - days * 86400

    def file_times(self, lines):
        """A list of files with their times (body format of The Sleuth Kit). Everything stays in the list; the
        records are the files that changed shortly before the collection, and new programs of a longer time."""
        total = kept = bad = 0
        near, far, newest = self.since(self.days), self.since(max(self.days, PROGRAM_DAYS)), _seconds(self.clock.latest) + 86400
        for line in lines:
            p = line.rstrip("\n").split("|")
            if len(p) != 11:
                if len(p) < 11:
                    bad += 1
                    continue
                p = [p[0], "|".join(p[1:-9])] + p[-9:]
            total += 1
            try:
                written, changed, made = int(p[8]), int(p[9]), int(p[10])
            except ValueError:
                bad += 1
                continue
            if written < far and changed < far and made < far:
                continue
            path, folder = p[1], p[3][:1] == "d"
            gone = path.endswith(" (deleted)")
            if gone:
                path = path[:-10]
            second = path.endswith(" ($FILE_NAME)")
            if second:
                path = path[:-13]
            when = {}
            if folder or second:                        # a folder changes with every file in it; the second dates only matter for the creation
                if near <= made <= newest:
                    when[made] = ["created (second date of the file table)" if second else "created"]
            else:
                if near <= made <= newest or far <= made <= newest and _CARRIER.search(path):
                    when[made] = ["created"]
                if near <= written <= newest:
                    when.setdefault(written, []).append("written")
                if not when and near <= changed <= newest:
                    when[changed] = ["details changed"]
            for t, what in when.items():
                what = ", ".join(what)
                kept += 1
                self.add("file time", "%s: %s%s%s" % (what, path, " (folder)" if folder else " (%s)" % size_text(int(p[6])) if p[6].isdigit() else "", ", now deleted" if gone else ""),
                         _epoch(t), _owner_of(path), "entry " + p[2], label=what + (", now deleted" if gone else ""))
            if self.full:
                break
        return "file list", PART if self.full else READ, "%s files and folders are in the list. In the timeline: changes of the last %d days and new programs, scripts and archives of the last %d days.%s" % (
            format(total, ","), self.days, max(self.days, PROGRAM_DAYS), " %d lines have another form." % bad if bad else "")

    def file_changes(self, lines):
        next(lines)
        near = _epoch(self.since(self.days))
        for i, line in enumerate(lines):
            p = line.rstrip("\n").split("\t")
            if len(p) == 4 and p[0] >= near:
                self.add("file change", "%s: %s%s" % (p[1], p[2], ", before: " + p[3] if p[3] else ""), p[0][:19] + "Z", _owner_of(p[2]), "line %d" % (i + 2), label=p[1])
        return "list of file changes", READ, "From the change journal of Windows."

    def key_times(self, lines):
        next(lines)
        near, total = _epoch(self.since(self.days)), 0
        for i, line in enumerate(lines):
            t, _, key = line.rstrip("\n").partition("\t")
            total += 1
            if t >= near and not key.startswith("Amcache"):
                self.add("registry key", "changed: " + key, t[:19] + "Z", pos="line %d" % (i + 2), label=key.split("\\")[0])
        return "list of registry keys", READ, "%s keys are in the list. In the timeline: changes of the last %d days. Which value changed is not recorded by Windows." % (format(total, ","), self.days)

    def has(self, kind):
        return (self.host, kind) in self.done_by_tool

    def evtx(self, fh, exported=False):
        problems = {}
        for f in (self.logs.read_export if exported else self.logs.read_evtx)(fh, problems):
            t = self.clock.value(f.get("_time"))
            eid, channel = f.get("EventID", ""), f.get("Channel", "")
            host = f.get("Computer") or self.host
            skip = ("EventID", "Channel", "Computer", "Provider_Name", "Version", "Level", "Task", "Opcode", "Keywords", "EventRecordID", "UserID")
            text = _flat({k: v for k, v in f.items() if k[0] != "_" and k not in skip and not str(v).startswith("%%")})
            flow = None
            src = _ip(f.get("IpAddress") or f.get("SourceIp") or f.get("SourceAddress") or f.get("Source Network Address") or "")
            dst = _ip(f.get("DestinationIp") or f.get("DestAddress") or "")
            if src or dst:
                num = lambda *k: next((int(f[x]) for x in k if str(f.get(x, "")).isdigit()), 0)
                flow = {"src": src, "dst": dst, "sport": num("IpPort", "SourcePort"), "dport": num("DestinationPort", "DestPort")}
            host = self.same_host(host)
            label = "%s event %s" % (channel or "Windows", eid)
            self.add("event", "%s: %s" % (label, text), t, _row_user(f), f.get("EventRecordID", ""), flow, host, label=label)
            if eid == "4688" and channel == "Security":
                path = str(f.get("NewProcessName") or "")
                self.program("started", _pid(f.get("NewProcessId", 0)), _pid(f.get("ProcessId", 0)), re.split(r"[\\/]", path)[-1], path, str(f.get("CommandLine") or ""), _row_user(f), t,
                             parent_name=re.split(r"[\\/]", str(f.get("ParentProcessName") or ""))[-1], host=host)
            elif channel.endswith("Sysmon/Operational") and eid == "1":
                path, sha = str(f.get("Image") or ""), _SHA.search(str(f.get("Hashes") or ""))
                self.program("started", _pid(f.get("ProcessId", 0)), _pid(f.get("ParentProcessId", 0)), re.split(r"[\\/]", path)[-1], path, str(f.get("CommandLine") or ""), str(f.get("User") or ""), t,
                             sha.group() if sha else "", parent_name=re.split(r"[\\/]", str(f.get("ParentImage") or ""))[-1], host=host)
            elif channel.endswith("Sysmon/Operational") and eid == "3" and flow:
                self.socket(_pid(f.get("ProcessId", 0)), re.split(r"[\\/]", str(f.get("Image") or ""))[-1], t, flow["src"], flow["sport"], flow["dst"], flow["dport"], "event", host)
            if self.hunt:
                self.hunt.event([channel], self.logs.same_names(self.logs._defender(f)), "windows")
        n = problems.get("damaged records", 0)
        return "Windows events (JSON export)" if exported else "Windows event log", PART if n else READ, "%d damaged records were left out." % n if n else ""

    def same_host(self, name):
        """PC1.corp.local, pc1 and PC1 are one computer when one was collected as PC1."""
        short = name.split(".")[0].lower()
        return self.known_hosts.get(short) or self.known_hosts.setdefault(short, name)

    def hive(self, h, kind):
        seen = set()
        for path in HIVE_KEYS[kind]:
            for where, key in h.find(path):
                if where in seen:
                    continue
                seen.add(where)
                vals = list(h.values(key))
                if where.lower().count("\\services\\") and not where.lower().endswith("parameters"):
                    vals = [v for v in vals if v[0].lower() in ("imagepath", "start", "objectname", "displayname", "servicedll")]
                if "uninstall" in where.lower() or "profilelist" in where.lower():
                    vals = [v for v in vals if v[0].lower() in ("displayname", "installdate", "publisher", "profileimagepath", "installlocation")]
                for i in range(0, len(vals), 12):
                    self.add("registry", "%s%s: %s" % (kind, where, "; ".join("%s = %s" % v for v in vals[i:i + 12])), key["time"], pos=where)
        for where in BAGS.get(kind, ()):
            for _, key in h.find(where):
                self.bags(h, key, where)
        if kind == "NTUSER":
            self.chosen(h)
        newest = "%d newest change(s) were taken from its journal. " % h.replayed if h.replayed else "Written to while it was copied: the newest changes can be missing. " if h.unsaved else ""
        return "registry (%s)" % kind, READ, newest + "Start places, services and traces of use were read, not every key."

    def bags(self, h, top, where):
        """Shellbags. The time of a key is the last time that one of its folders moved to the first place, so only that folder has a sure time."""
        todo, n = [(top, [], where, "")], 0
        while todo and n < 50000:
            key, names, pos, _ = todo.pop()
            values = h.raw(key)
            order = _order(values.get("MRUListEx"))
            below = {c["name"]: c for c in h.children(key)}
            for number, b in values.items():
                if not number.isdigit() or len(b) < 4:
                    continue
                n += 1
                try:
                    name, kind, times = shell_item(b[:struct.unpack_from("<H", b)[0] or None])
                except (struct.error, IndexError, ValueError):
                    continue
                path, child = names + [name], below.get(number)
                first = bool(order) and order[0] == int(number)
                made = "; ".join("%s %s" % (word, times[k]) for k, word in (("created", "folder created"), ("changed", "folder changed")) if times.get(k))
                sure = "last opened at this time" if first else "opened before; the time was not kept"
                self.add("folder opened", "%s; %s%s" % (_joined(path), sure, "; " + made if made else ""), key["time"] if first else "", self.person, pos=pos + "\\" + number)
                if child and len(path) < 64:
                    todo.append((child, path, pos + "\\" + number, ""))

    def chosen(self, h):
        """Files a person opened or saved in a program, and programs they started from the desktop."""
        base = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
        rows = [(w, k, "opened or saved in a program") for w, k in h.find(base + "ComDlg32\\OpenSavePidlMRU\\*")]
        rows += [(w, k, "last folder of a program") for w, k in h.find(base + "ComDlg32\\LastVisitedPidlMRU")]
        rows += [(w, k, "opened document") for w, k in h.find(base + "RecentDocs")]
        for where, key, what in rows:
            values = h.raw(key)
            order = _order(values.get("MRUListEx"))
            for number, b in values.items():
                if not number.isdigit():
                    continue
                try:
                    if what.startswith("opened or"):
                        text = shell_path(b)[0]
                    else:
                        end = next((i for i in range(0, len(b) - 1, 2) if b[i:i + 2] == b"\0\0"), len(b))
                        text = b[:end].decode("utf-16-le", "replace")
                        if what.startswith("last"):
                            text += " in " + (shell_path(b[end + 2:])[0] or "an unknown folder")
                except (struct.error, IndexError, ValueError):
                    continue
                first = bool(order) and order[0] == int(number)
                if text:
                    self.add("file chosen", "%s: %s; %s" % (what, text, "at this time" if first else "before; the time was not kept"), key["time"] if first else "", self.person, pos=where + "\\" + number)
        for where, key in h.find(base + "UserAssist\\*\\Count"):
            for name, b in h.raw(key).items():
                if len(b) >= 68 and not name.startswith("HRZR_PGY"):
                    count, when = struct.unpack_from("<I", b, 4)[0], struct.unpack_from("<Q", b, 60)[0]
                    path = codecs.decode(name, "rot13")
                    for g, folder in (("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "C:\\Windows\\System32"), ("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", "C:\\Windows\\SysWOW64"), ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", "C:\\Windows"),
                                      ("{6D809377-6AF0-444B-8957-A3773F02200E}", "C:\\Program Files"), ("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", "C:\\Program Files (x86)")):
                        path = path.replace(g, folder)
                    if when:
                        self.add("program start", "%s started from the desktop or the start menu, %d time(s) in all; this is the last one" % (path, count), _filetime(when), self.person, pos=where)

    def browser(self, fh, name, full):
        """History and downloads of Chrome, Edge and Firefox."""
        tmp = tempfile.mkdtemp(prefix="hawk-")
        try:
            path = os.path.join(tmp, "h.db")
            with open(path, "wb") as out:
                shutil.copyfileobj(fh, out)
            for end in ("-wal",):                        # the newest pages can still be in the side file
                if full and os.path.isfile(full + end):
                    shutil.copyfile(full + end, path + end)
            db = sqlite3.connect(path)
            db.text_factory = lambda b: b.decode("utf-8", "replace")
            try:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                chrome = lambda v: _epoch(v / 1e6 - 11644473600) if v else ""
                if {"urls", "visits"} <= tables:
                    for i, (t, url, title) in enumerate(db.execute("SELECT v.visit_time, u.url, u.title FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time")):
                        self.add("web page", "%s; title: %s" % (url[:1500], title), chrome(t), pos="visit %d" % (i + 1))
                    if "downloads" in tables:
                        for i, (t, target, url, n) in enumerate(db.execute("SELECT start_time, target_path, tab_url, total_bytes FROM downloads ORDER BY start_time")):
                            self.add("download", "%s; from: %s; %s bytes" % (target, url[:1200], n), chrome(t), pos="download %d" % (i + 1))
                    return "browser history", READ, ""
                if "moz_places" in tables:
                    for i, (t, url, title) in enumerate(db.execute("SELECT v.visit_date, p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date")):
                        self.add("web page", "%s; title: %s" % (url[:1500], title), _epoch((t or 0) / 1e6), pos="visit %d" % (i + 1))
                    if "moz_annos" in tables:
                        for i, (t, url, what) in enumerate(db.execute("SELECT a.dateAdded, p.url, a.content FROM moz_annos a JOIN moz_places p ON p.id = a.place_id WHERE a.content LIKE 'file:%'")):
                            self.add("download", "%s; from: %s" % (what, url[:1200]), _epoch((t or 0) / 1e6), pos="download %d" % (i + 1))
                    return "browser history", READ, ""
                return "database", CLOSED, "A program's own database. No reader for: %s" % ", ".join(sorted(tables)[:5])
            finally:
                db.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def shortcut(self, d, shown):
        flags = struct.unpack_from("<I", d, 20)[0]
        times = [_filetime(t) for t in struct.unpack_from("<3Q", d, 28)]
        pos, target, names = 76, "", []
        if flags & 1:
            size = struct.unpack_from("<H", d, pos)[0]
            names = [m.group().decode("utf-16-le") for m in re.finditer(b"(?:[\\x20-\\x7e]\\0){3,}", d[pos + 2:pos + 2 + size])]
            pos += 2 + size
        if flags & 2:
            size, _, what = struct.unpack_from("<III", d, pos)
            if what & 1:
                target = d[pos + struct.unpack_from("<I", d, pos + 16)[0]:].split(b"\0")[0].decode("cp1252", "replace")
            pos += size
        parts = []
        for bit in (4, 8, 16, 32):
            if flags & bit:
                n = struct.unpack_from("<H", d, pos)[0]
                w = 2 if flags & 128 else 1
                parts.append(d[pos + 2:pos + 2 + n * w].decode("utf-16-le" if w == 2 else "cp1252", "replace"))
                pos += 2 + n * w
        self.add("shortcut", "%s opens %s; %s" % (shown.rsplit("/", 1)[-1], target or "\\".join(names) or "(no path)", "; ".join(p for p in parts if p)), times[2] or times[0], pos="target written")
        return "shortcut", READ, ""

    def jump_list(self, d, shown):
        """Files a program opened lately. Every entry is a shortcut; they are found by their first bytes."""
        at, lost = d.find(_LNK), 0
        while at >= 0:
            end = d.find(_LNK, at + 8)
            try:
                self.shortcut(d[at:end if end > 0 else None], shown)
            except (struct.error, IndexError, ValueError):
                lost += 1
            at = end
        return "jump list", PART if lost else READ, "%d entries are cut into pieces and were left out." % lost if lost else ""

    def json(self, fh, code, size, name):
        if size > 200 * 1024 * 1024 and not name.endswith((".jsonl", ".ndjson")):
            return "JSON", CLOSED, "Larger than 200 MB."
        raw = fh.read(MAX_MEMBER).decode(code, "replace")
        try:
            doc = json.loads(raw, strict=False)
        except ValueError:
            doc = [json.loads(line, strict=False) for line in raw.splitlines() if line.strip()]
        if isinstance(doc, dict) and doc.get("ArtifactType") in ANALYSIS or isinstance(doc, dict) and doc.get("report_type"):
            return "result of the tool", READ, "Its findings are used directly."
        if isinstance(doc, dict) and "verdict" in doc and "findings" in doc:
            return "malware scan", READ, "Its findings are used directly."
        if isinstance(doc, dict) and doc.get("hawk_memory") == 1:
            return self.memory(doc)
        what = str(doc.get("ArtifactType") or doc.get("collector") or "") if isinstance(doc, dict) else ""
        if isinstance(doc, dict) and "collector" in doc and isinstance(doc.get("findings"), list):
            for i, f in enumerate(doc["findings"]):
                if isinstance(f, dict):
                    self.linux_row(f, i, what)
            return "collected: " + what, READ, ""
        rows = [("", doc)] if isinstance(doc, list) else [(k, v) for k, v in doc.items() if k not in ("ChainOfCustody",)] if isinstance(doc, dict) else []
        single = {}
        for k, v in rows:
            if isinstance(v, list):
                for i, r in enumerate(v):
                    self.table_row(r, "%s[%d]" % (k, i), what or k)
            elif isinstance(v, dict):
                self.table_row(v, k, what or k)
            else:
                single[k] = v
        if single:
            self.table_row(single, "header", what)
        return ("collected: " + what) if what else "JSON", READ, ""

    def memory(self, doc):
        """Saved Volatility results: programs, connections, services and typed commands of the moment the memory was copied."""
        windows = doc.get("os") == "windows"
        self.host = self.host or self.same_host(str(doc.get("host") or ""))
        rows = lambda name: [r for r in ((doc.get("plugins") or {}).get(("windows." if windows else "linux.") + name) or {}).get("rows") or [] if isinstance(r, dict)]
        first = lambda r, *names: next((r[n] for n in names if r.get(n) not in (None, "", "N/A", "-")), "")
        when = lambda r, *names: self.clock.value(str(first(r, *names)))
        commands, names, listed = {}, {}, set()
        for r in rows("cmdline" if windows else "psaux"):
            args = str(first(r, "Args", "ARGS"))
            if "required memory at" not in args.lower():
                commands[_pid(r.get("PID"))] = args
        for source in ("pslist", "psscan"):
            for i, r in enumerate(rows(source)):
                pid, name = _pid(r.get("PID")), str(first(r, "ImageFileName", "COMM"))
                if not pid or not name or pid in listed:
                    continue
                ended, started, command = when(r, "ExitTime"), when(r, "CreateTime", "CREATION TIME"), commands.get(pid, "")
                if source == "psscan" and (ended or not re.match(r"[\w .\-()+:/]{2,16}$", name) or str(r.get("EXIT_STATE") or "TASK_RUNNING") != "TASK_RUNNING" or not windows and _pid(r.get("TID")) != pid):
                    continue
                listed.add(pid)
                names[pid] = name
                self.add("collected", "In memory: %s (PID %d), started by PID %d%s%s%s" % (name, pid, _pid(r.get("PPID")), ", ended " + ended if ended else "", ". Found only by searching the memory, not in the list of the system" if source == "psscan" else "",
                                                                                       ", command: " + command if command else ""), started, pos="%s[%d]" % (source, i), label="Programs in memory")
                if not ended:
                    path = (command[1:].split('"')[0] if command[:1] == '"' else command.split(" ")[0]) if command else ""
                    path = re.sub(r"^\\\?\?\\", "", path)
                    self.program("memory", pid, _pid(r.get("PPID")), name, path if re.match(r"(?i)[a-z]:\\|/|\\systemroot", path) else "", command, "", started)
        for i, r in enumerate(rows("netscan" if windows else "sockstat")):
            src, dst = str(first(r, "LocalAddr", "Source Addr")), str(first(r, "ForeignAddr", "Destination Addr"))
            sport, dport, pid = _pid(first(r, "LocalPort", "Source Port")), _pid(first(r, "ForeignPort", "Destination Port")), _pid(first(r, "PID", "Pid", "pid"))
            if not _ip(src) and not _ip(dst):
                continue
            name, state, t = str(first(r, "Owner", "Process Name") or names.get(pid, "")), str(first(r, "State")), when(r, "Created")
            flow = {"src": _ip(src), "dst": _ip(dst), "sport": sport, "dport": dport} if _ip(src) and _ip(dst) and dport else None
            self.add("network" if flow else "collected", "In memory: %s (PID %d) %s:%d to %s:%d %s" % (name or "unknown", pid, src, sport, dst or "-", dport, state), t, pos="netscan[%d]" % i, flow=flow, label="Connections in memory")
            self.socket(pid, name, t, src, sport, dst, dport, state or "in memory")
        for i, r in enumerate(rows("bash")):
            self.add("command", "%s" % first(r, "Command"), when(r, "CommandTime"), pos="bash[%d]" % i, label="Commands in memory")
        for i, r in enumerate(rows("svcscan")):
            self.add("collected", "In memory: service %s, %s, %s: %s" % (first(r, "Name"), first(r, "Display"), first(r, "State"), first(r, "Binary (Registry)", "Binary")), pos="svcscan[%d]" % i, label="Services in memory")
        for i, r in enumerate(rows("malware.malfind")):
            self.add("collected", "In memory: %s (PID %d) has memory that can be written and run at %s, %s %s" % (first(r, "Process"), _pid(r.get("PID")), first(r, "Start VPN", "Start"), first(r, "Protection"), first(r, "Notes")), pos="malfind[%d]" % i, label="Code in memory")
        return "memory image", READ, ""

    def assistant(self, what, fh, code, shown):
        """A file of an AI assistant. The label of a record says what is wrong with it: "danger", "setup" or "orders", with the kind behind it."""
        name, user = ai.who(shown), ai.owner(shown)
        if what == "session":
            acts, closed = ai.session(io.TextIOWrapper(fh, encoding="utf-8", errors="replace", newline="\n"))
            words = {"command": "ran a command", "file": "wrote a file", "web": "read from the internet", "tool": "used the tool"}
            for a in acts:
                bad = ai.danger(a["text"]) if a["what"] == "command" else None
                t = self.clock.value(a["time"])
                self.add("AI assistant", "%s %s%s: %s%s" % (name, words[a["what"]], "" if a["done"] else " (refused by the user)", ai._mask(a["text"]), " (in %s)" % a["cwd"] if a["cwd"] else ""), t, user, a["pos"],
                         label="danger:" + bad["code"] if bad and a["done"] else "")
                for kind, says in a["hidden"]:
                    if kind == "invisible" or a["what"] in ("web", "tool"):
                        self.add("AI assistant", "%s was given a text with hidden orders by: %s. %s" % (name, a["text"][:300], says), t, user, a["pos"], label="orders:" + kind)
            return "protocol of an AI assistant", READ, "Only what the assistant did is in the timeline. %s entries of the conversation stay closed: they are private." % format(closed, ",")
        text = fh.read(MAX_MEMBER).decode(code, "replace")
        t = self.clock.latest
        if what == "orders":
            self.add("AI assistant", "Rules for %s: %s" % (name, " ".join(text.split())[:600]), pos="file", user=user)
            for kind, says in ai.hidden(text):
                self.add("AI assistant", "Hidden orders for %s in %s. %s" % (name, shown.rsplit("/", 1)[-1], says), t, user, "file", sure=False, label="orders:" + kind)
            bad = ai.danger(text)
            if bad and bad["level"] == "critical":
                self.add("AI assistant", "Rules for %s in %s name a command that %s" % (name, shown.rsplit("/", 1)[-1], bad["words"]), t, user, "file", sure=False, label="orders:" + bad["code"])
            return "rules for an AI assistant", READ, ""
        for s in ai.settings(text, shown):
            self.add("AI assistant", "%s, %s: %s" % (name, s["what"], s["text"]), "", user, "file", label="setup:" + s["problems"][0][0] if s["problems"] else "")
        return "settings of an AI assistant", READ, "Values of keys are not shown."

    def table_row(self, r, pos, what):
        if not isinstance(r, dict):
            if r not in (None, ""):
                self.add("collected", "%s: %s" % (what, _flat(r)) if what else _flat(r), pos=pos)
            return
        flow = flow_of(r)
        if not flow and _ip(r.get("RemoteAddress", "")):
            num = lambda k: int(r[k]) if str(r.get(k, "")).isdigit() else 0
            flow = {"src": _ip(r.get("LocalAddress", "")), "dst": _ip(r["RemoteAddress"]), "sport": num("LocalPort"), "dport": num("RemotePort")}
        text, t = "%s: %s" % (what, _flat(r)) if what else _flat(r), _row_time(r, self.clock)
        self.add("network" if flow and not what else "collected", text, t, _row_user(r), pos, flow, label=what, sha=self.only_file(r, text))
        name = str(r.get("ProcessName") or "")
        if what == "RunningProcesses" and name:
            self.program("running", _pid(r.get("PID", 0)), _pid(r.get("ParentPID", 0)) if r.get("ParentIsStale") is not True else 0, name, str(r.get("ExecutablePath") or ""), str(r.get("CommandLine") or ""),
                         str(r.get("Owner") or ""), t, str(r.get("SHA256") or ""), str(r.get("SignatureStatus") or ""), str(r.get("ParentName") or ""))
        elif what == "NetworkConnections" and r.get("PID"):
            num = lambda k: int(r[k]) if str(r.get(k, "")).isdigit() else 0
            self.socket(_pid(r["PID"]), name, t, str(r.get("LocalAddress") or ""), num("LocalPort"), str(r.get("RemoteAddress") or ""), num("RemotePort"), str(r.get("State") or ""))

    @staticmethod
    def only_file(r, text):
        """The SHA-256 when a row describes a file and nothing it did. A clean PowerShell with a bad command must never look clean."""
        found = _SHA.findall(text)
        if len(set(found)) != 1:
            return ""
        command = str(r.get("CommandLine") or r.get("cmdline") or "").strip()
        path = str(r.get("ExecutablePath") or r.get("Path") or r.get("exe") or r.get("path") or "")
        rest = re.sub(r'^"[^"]*"\s*', "", command) if command.startswith('"') else command[len(path):].strip() if path and command.lower().startswith(path.lower()) else command
        name = re.split(r"[\\/]", path)[-1] or str(r.get("ProcessName") or "")
        if rest.strip() and rest.strip().lower() != name.lower() or _TOOLS.search(name):
            return ""
        return found[0]

    def linux_row(self, f, i, what):
        data = f.get("data")
        title = "%s: %s" % (what, f.get("description") or f.get("subcategory") or "")
        t = self.clock.value(f.get("event_time"))
        small = {}
        for k, v in (data.items() if isinstance(data, dict) else [("", data)]):
            if isinstance(v, str) and v.count("\n") > 2:
                heads = []
                for n, line in enumerate(v.splitlines()):
                    if line.strip():
                        flow, words = flow_in(line), line.split()
                        self.add("collected", "%s / %s: %s" % (what, k, line.strip()), self.clock.find(line)[0], pos="findings[%d].%s line %d" % (i, k, n + 1), flow=flow, label="%s / %s" % (what, k))
                        if k == "ps_elf":
                            if "PPID" in words and "CMD" in words:
                                heads = words
                            elif heads:
                                p = line.split(None, len(heads) - 1)
                                if len(p) == len(heads):
                                    row = dict(zip(heads, p))
                                    path = row["CMD"].split(" ")[0]
                                    self.program("running", _pid(row.get("PID", 0)), _pid(row["PPID"]), path.strip("[]").rsplit("/", 1)[-1] or path, path if path[:1] == "/" else "", row["CMD"], row.get("UID", ""))
                        for m in re.finditer(r'\("([^"]*)",pid=(\d+)', line):
                            a, b = ([_IP_PORT.search(w) for w in words if _IP_PORT.search(w)] + [None, None])[:2]
                            if a:
                                self.socket(int(m.group(2)), m.group(1), "", a.group(1), _pid(a.group(2)), b.group(1) if b else "", _pid(b.group(2)) if b else 0, next((w for w in words[:3] if w.isupper()), ""))
            else:
                small[k] = v
        text = ("%s; %s" % (title, _flat(small)))[:MAX_TEXT]
        self.add("collected", text, t, _row_user(small), "findings[%d]" % i, label=str(f.get("subcategory") or what), sha=self.only_file(small, text))

    def mail(self, fh):
        """One saved mail: who, when, subject, attachments with their hash, links and the beginning of its text."""
        msg = email.message_from_binary_file(fh, policy=email.policy.default)

        def head(key):
            try:
                return re.sub(r"\s+", " ", str(msg.get(key) or "")).strip()[:300]
            except Exception:                            # a header written to break readers
                return ""

        def when(text):
            try:
                t = email.utils.parsedate_to_datetime(text)
                return (t.astimezone(datetime.timezone.utc) if t.tzinfo else t).strftime("%Y-%m-%dT%H:%M:%SZ")
            except Exception:
                return ""
        try:
            hops = [re.sub(r"\s+", " ", str(x)) for x in msg.get_all("Received") or []]
        except Exception:
            hops = []
        arrived, sent = when(hops[0].rsplit(";", 1)[-1]) if hops else "", when(head("Date"))
        words, links, files = [], [], []
        for part in msg.walk():
            if part.is_multipart():
                continue
            try:
                name, data = part.get_filename() or "", part.get_payload(decode=True) or b""
            except Exception:
                continue
            if name:
                files.append("%s (%s, sha256 %s)" % (re.sub(r"\s+", " ", name)[:120], size_text(len(data)), hashlib.sha256(data).hexdigest()))
            elif part.get_content_maintype() == "text":
                text = data[:400000].decode("utf-8", "replace")
                links += re.findall(r"(?i)\bhttps?://[^\s\"'<>)]+", text)
                if "html" in part.get_content_type():
                    text = re.sub(r"(?is)<(style|script)\b.*?</\1>|<[^>]+>", " ", text)
                words.append(re.sub(r"\s+", " ", text).strip())
        rows = [("from", head("From")), ("reply to", head("Reply-To")), ("to", head("To")), ("subject", head("Subject")), ("arrived", arrived), ("sent, as the sender says", sent),
                ("came from", "; ".join(ip for x in hops[-1:] for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", x))), ("attachments", ", ".join(files[:10])),
                ("links", " ".join(x[:200] for x in list(dict.fromkeys(links))[:12])), ("text", " ".join(words)[:500])]
        self.add("mail", "mail " + "; ".join("%s: %s" % r for r in rows if r[1]), arrived or sent, email.utils.parseaddr(head("To"))[1], pos="mail")
        return "mail", READ, ""

    def text(self, fh, head, low, name, size):
        if size > 2 * 1024 * 1024 * 1024:
            return "text", CLOSED, "Larger than 2 GB. Split the file and run again."
        lines = (line.rstrip("\r\n")[:20000] for line in fh)
        first = [x for x in head.splitlines()[:-1] or head.splitlines() if x.strip()][:40]
        if _HISTORY.search(low):
            return self.history(lines, bool(re.match(r"consolehost|ps_?history", name)))
        if re.search(r"(^|[_\-/.])audit\.log([.\-]\d+)?$", low) or first and re.search(r"type=\S+ msg=audit\(", first[0]):
            return self.audit(lines)
        head_line = next((x for x in first if x.startswith(("#Fields:", "#fields"))), "")
        if head_line:
            return self.columns(lines)
        if first and self.looks_like_table(first):
            return self.table(lines, first[0])
        stamps = sum(1 for x in first if self.clock.find(x)[0])
        if stamps and stamps * 2 >= len(first) or _LOGNAME.search(low) and stamps:
            return self.log(lines, low)
        if _LINES.search(low):
            for i, line in enumerate(lines):
                if line.strip() and not (line.lstrip().startswith("#") and not line.startswith("#!")):
                    m = re.match(r"([^:\s]+):[^:]*:[1-9]\d{3,}:", line) if name == "passwd" else None
                    self.add("setting", "%s: %s" % (name, line.strip()), user=m.group(1) if m else "", pos="line %d" % (i + 1))
            return "settings", READ, ""
        part, start, used, parts = [], 1, 0, 0
        for i, line in enumerate(lines):
            line = re.sub(r"\s+", " ", line).strip()
            if used + len(line) > MAX_TEXT - 200 and part:
                self.add("text file", "%s: %s" % (name, " ".join(part)), pos="line %d" % start)
                part, used, parts = [], 0, parts + 1
                if parts >= MAX_PARTS:
                    return "text", PART, "A long text without times: only its beginning is kept. The full file is in the evidence."
            if line:
                start = start if part else i + 1
                part.append(line[:MAX_TEXT])
                used += len(line) + 1
        if part:
            self.add("text file", "%s: %s" % (name, " ".join(part)), pos="line %d" % start)
        return "text", READ, ""

    def history(self, lines, windows):
        t, n = "", 0
        for i, line in enumerate(lines):
            m = re.match(r"#(\d{10})$", line) or re.match(r": (\d{10}):\d+;(.*)$", line) or re.match(r"\s+when: (\d{10})$", line)
            if m:
                t = _epoch(m.group(1))
                if m.lastindex == 1:
                    continue
                line = m.group(2)
            line = re.sub(r"^- cmd: ", "", line)
            if not line.strip():
                continue
            n += 1
            self.add("command", line, t, pos="line %d" % (i + 1))
            if self.hunt:
                f = {"CommandLine": line, "Image": line.split(" ")[0], "ScriptBlockText": line, "Computer": self.host, "_time": t, "EventID": "4104",
                     "Channel": "typed commands", "EventRecordID": "line %d" % (i + 1)}
                self.hunt.event(["Microsoft-Windows-PowerShell/Operational"] if windows else ["linux:process_creation"], f, "windows" if windows else "linux")
            t = "" if not windows else t
        return "typed commands", READ, "" if n else "No commands in it."

    def audit(self, lines):
        for what, f in self.logs.read_audit(lines):
            if what != "auditd" or f.get("type") in ("USER_LOGIN", "USER_AUTH", "USER_ACCT", "USER_CMD", "ADD_USER", "DEL_USER", "ADD_GROUP", "USER_CHAUTHTOK", "SERVICE_START", "SERVICE_STOP", "CONFIG_CHANGE", "ANOM_PROMISCUOUS", "AVC"):
                src = _ip(f.get("addr", ""))
                label = f.get("type") or what
                self.add("audit", ("%s: " % label) + _flat({k: v for k, v in f.items() if k[0] != "_"}), f.get("_time", ""), str(f.get("acct") or f.get("User") or ""),
                         flow={"src": src} if src else None, label=label)
                if what == "process_creation":
                    path = str(f.get("Image") or "")
                    self.program("started", _pid(f.get("ProcessId", 0)), _pid(f.get("ParentProcessId", 0)), path.rsplit("/", 1)[-1], path, str(f.get("CommandLine") or ""), str(f.get("User") or ""), f.get("_time", ""))
            if self.hunt:
                g = dict(f, Computer=f.get("Computer") or self.host)
                self.hunt.event(["linux:" + what] + (["linux:any"] if what == "auditd" else []), g, "linux")
        return "audit log", READ, "Program starts, new files, logons and account changes are kept as records; every line was checked against the rules."

    def log(self, lines, low):
        unsure = False
        hunt = self.hunt if re.search(r"(auth|secure|syslog|messages|cron|sudo|journal)", low) else None
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            # A list of timers starts with the next run, which is a plan. The time that counts is the last run.
            t, sure = self.clock.find(line if not low.endswith("commands/timers.txt") else re.sub(r"^\s*[A-Z][a-z]{2} \d{4}-\d\d-\d\d \S+( [A-Z]+)?", "", line))
            unsure = unsure or bool(t) and not sure and not self.clock.shift
            flow = flow_in(line)
            host = self.host
            m = re.match(r"(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d{1,2} [\d:]{8}|\d{4}-\d\d-\d\dT\S+) ([\w.\-]+) (?:([\w./@\-]+)(?:\(\w+\))?(?:\[\d+\])?:)?", line)
            if m and (not self.host or self.guess):
                host = self.same_host(m.group(1))
            who = _WHO.search(line)
            src = None
            web = self.logs.web_request(line) if '] "' in line else None
            if web:
                self.add("web request", line, t, pos="line %d" % (i + 1), flow={"src": _ip(web["c-ip"])} if _ip(web["c-ip"]) else None, host=host, sure=sure, label=web["cs-method"] + " " + web["sc-status"])
                if self.hunt:
                    self.hunt.web(dict(web, Computer=host, _time=t), "linux")
                continue
            if not flow:
                f = re.search(r"\bfrom[= ]\"?" + _IP, line)
                p = re.search(r"\bport (\d+)", line)
                src = {"src": f.group(1), "sport": int(p.group(1)) if p else 0} if f and _ip(f.group(1)) else None
            self.add("network" if flow else "log", line, t, who.group(1).rstrip(".") if who else "", "line %d" % (i + 1), flow or src, host, sure or bool(self.clock.shift), label=(m.group(2) or "") if m else "")
            if hunt:
                for kinds, f in self.logs.read_text([line], int((t or self.clock.latest)[:4])):
                    f["Computer"], f["_time"] = host, t
                    hunt.event(["linux:" + k for k in kinds], f, "linux")
        return "log", READ, "Its times name no zone. They were read as UTC." if unsure else ""

    def looks_like_table(self, first):
        """A header with names, and rows with the same number of columns."""
        if _SYSLOG.match(first[0]):                             # a dated line is an entry, no header
            return False
        for sep in (",", "\t", ";", "|"):
            n = first[0].count(sep)
            if n >= 2 and len(first) > 1 and not re.search(r"\d{4}-\d\d-\d\d|\d+\.\d+\.\d+\.\d+", first[0]):
                rows = list(csv.reader(first[:10], delimiter=sep))
                if all(len(r) == len(rows[0]) for r in rows):
                    self.sep = sep
                    return True
        return False

    def table(self, lines, header):
        rows = csv.reader(lines, delimiter=self.sep)
        names = next(rows)
        while not any(names):
            names = next(rows)
        for i, r in enumerate(rows):
            if any(r):
                row = dict(zip(names, r))
                flow = flow_of(row)
                self.add("network" if flow else "table row", _flat(row), _row_time(row, self.clock), _row_user(row), "row %d" % (i + 2), flow)
        return "table (CSV)", READ, ""

    def columns(self, lines):
        """W3C logs (IIS, Windows firewall) and Zeek logs: the names stand in a #Fields line."""
        names, sep = [], None
        for i, line in enumerate(lines):
            if line.startswith("#"):
                if line.lower().startswith("#fields"):
                    names = line.split(None, 1)[1].split("\t" if "\t" in line else None) if len(line.split(None, 1)) > 1 else []
                    sep = "\t" if "\t" in line else None
                continue
            row = dict(zip(names, line.split(sep)))
            row = {k: v for k, v in row.items() if v not in ("-", "(empty)")}
            flow = flow_of(row)
            if "cs-method" in row and self.hunt:
                self.hunt.web(dict(self.logs.web_row(row), Computer=self.host, _time=_row_time(row, self.clock)), "windows")
            self.add("network" if flow and "cs-method" not in row else "web request" if "cs-method" in row else "log", _flat(row), _row_time(row, self.clock), str(row.get("cs-username", "")),
                     "line %d" % (i + 1), flow)
        return "log with columns", READ, ""


ANALYSIS = {"RiskFindings", "CorrelationFindings", "LogRuleFindings", "IOC_Matches", "IOC_ThreatIntel", "ForensicTimeline"}


def _seconds(iso):
    try:
        return (datetime.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ") - datetime.datetime(1970, 1, 1)).total_seconds()
    except ValueError:
        return 0


# ---- what the records show ----------------------------------------------------------------

def _number(prefix, text):
    """The same short ID for the same thing in every run."""
    return "%s-%04d" % (prefix, int(hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:8], 16) % 10000)


def size_text(n):
    for unit, step in (("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= step:
            v = "%.1f" % (float(n) / step)
            return (v[:-2] if v.endswith(".0") else v) + " " + unit
    return "%d bytes" % n


def _inside(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # The three example networks of RFC 5737 stand for the internet in training cases.
    return a.is_private and not ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))


def _outside(ip):
    if ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")):
        return True
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# Commands that ask a question about the computer. One alone is ordinary work; many different ones in a row are a stranger who looks around.
_LOOK = (("who am I", r"(?:whoami|id|quser|logname)"), ("which system is this", r"(?:uname|hostnamectl|lsb_release|systeminfo|ver)|cat /etc/(?:issue|os-release|\S*-release)|hostname"),
         ("which accounts exist", r"cat /etc/(?:passwd|group|shadow)|getent passwd|net1? (?:user|localgroup|group|accounts)|lastlog|last|w|who"), ("what may I do", r"sudo -l|whoami /(?:priv|all)|find / .*-perm"),
         ("which network is this", r"(?:ifconfig|ipconfig|route|arp)|ip (?:a|addr|address|r|route|n|neigh)"), ("which connections are open", r"(?:netstat|ss)"),
         ("which programs run", r"(?:ps|tasklist|pstree)|top -b"), ("which other computers are there", r"net1? view|nltest|cat /etc/hosts|nbtstat|(?:nmap|arp-scan)|dsquery"),
         ("which protection is there", r"wmic .*antivirus|sc(?:\.exe)? query windefend|systemctl status (?:auditd|falcon-sensor|clamav\S*)|getenforce|aa-status|netsh advfirewall"),
         ("which tasks are planned", r"crontab -l|schtasks(?:\.exe)? /query|cat /etc/crontab"))
_LOOKS = [(what, re.compile(r"(?i)^(?:%s)(?=\s|$)" % rx)) for what, rx in _LOOK]
_LINE = re.compile(r"(?i)\bCommandLine: ([^;]+)|\bNewProcessName: ([^;]+)|\bCOMMAND=(.+)$")
_ARG = re.compile(r'\ba(\d{1,2})=("[^"]*"|[0-9A-Fa-f]+)(?=\s|$)')


def _commands(kind, text):
    """The commands in one record, each without the folder of the program."""
    if "EXECVE" in text:
        args = [v[1:-1] if v[0] == '"' else bytes.fromhex(v).decode("utf-8", "replace") if len(v) % 2 == 0 else v for _, v in _ARG.findall(text)]
        line = " ".join(args)
    elif kind == "command":
        line = text
    else:
        m = _LINE.search(text)
        line = next((g for g in m.groups() if g), "") if m else ""
    for part in re.split(r"\s*(?:;|&&|\|\||\|)\s*", line[:2000]):
        part = re.sub(r"(?i)^\W*(?:sudo\s+(?!-l)|(?:/usr)?/bin/(?:ba|da|z)?sh\s+-c\s+|(?:ba|da|z)?sh\s+-c\s+|\S*cmd(?:\.exe)?[\"']?\s+/[ck]\s+)?[\"']*", "", part)
        first, _, rest = part.partition(" ")
        first = re.sub(r"(?i)\.exe[\"']*$", "", re.split(r"[\\/]", first.strip("\"'"))[-1])
        if first:
            yield (first + " " + rest).strip().strip("\"'")


def looked_around(db):
    """(host, user, first time, last time, questions, record numbers): at least five different questions within five minutes."""
    rows, out = {}, []
    for rid, host, t, kind, user, at, text in db.execute("SELECT id, host, time, kind, user, file, text FROM records WHERE kind IN ('command', 'audit', 'program start') OR kind = 'log' AND (text LIKE '%EXECVE%' OR text LIKE '%COMMAND=%') "
                                                         "OR kind = 'event' AND (text LIKE '%Sysmon/Operational event 1:%' OR text LIKE 'Security event 4688:%') ORDER BY file, id"):
        for line in _commands(kind, text):
            for what, rx in _LOOKS:
                if rx.match(line):
                    # Without a time (a history), records count as close when they lie close together in the file.
                    rows.setdefault((host, user if t else "%s\n%d" % (user, at), bool(t)), []).append((_seconds(t) if t else rid, rid, t, what, line))
                    break
    for (host, user, dated), r in sorted(rows.items(), key=lambda x: str(x[0])):
        r.sort()
        i = 0
        while i < len(r):
            j = i
            while j < len(r) and r[j][0] - r[i][0] <= (300 if dated else 25):
                j += 1
            asked = list(dict.fromkeys(x[3] for x in r[i:j]))
            if len(asked) >= 5:
                out.append((host, user.split("\n")[0], r[i][2], r[j - 1][2], asked, [x[1] for x in r[i:j]], [x[4] for x in r[i:j]]))
                break                       # one finding for each account is enough
            i += 1
    return out


_MAIL_HEAD = re.compile(rb"(?im)^(from|to|subject|date|received|message-id|return-path|mime-version|delivered-to):")
_RISKY = re.compile(r"(?i)\.(exe|scr|com|jse?|vb[se]|wsf|hta|lnk|iso|img|vhdx?|do[ct]m|xls[mb]|xltm|ppt?m|one|bat|cmd|ps1|msi|jar|zip|rar|7z|html?|svg|chm|cab)$")


def _mails(db, bad):
    """Mails whose file is also on a computer: (mail row, file name, link or "", host, IDs that name the address, record numbers, first time there)."""
    asked = 0
    for rid, t, text in db.execute("SELECT id, time, text FROM records WHERE kind = 'mail' ORDER BY time, id").fetchall():
        links = re.findall(r"https?://[^\s;]+", (re.search(r"; links: (.*?)(?:; text: |$)", text) or [""])[0])
        part = re.search(r"; attachments: (.*?)(?:; links: |; text: |$)", text)
        names = [(n, "") for n in re.findall(r"(?:^|, )([^,]+?) \([^()]*, sha256 [0-9a-f]{64}\)", part.group(1))] if part else []
        names += [(re.split(r"[?#]", x)[0].rsplit("/", 1)[-1], x) for x in links]
        known = sorted({i for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", " ".join(links)) for i in bad.get(ip, [])})
        for name, link in names:
            if len(name) < 7 or not re.search(r"\.\w{2,5}$", name) or not (_RISKY.search(name) or known) or asked >= 60:
                continue
            asked += 1
            hosts = {}
            for n, host, at in db.execute("SELECT id, host, time FROM records WHERE host != '' AND kind NOT IN ('mail', 'text file') AND text LIKE ? ESCAPE '\\' ORDER BY time = '', time LIMIT 500",
                                          ["%" + re.sub(r"([%_\\])", r"\\\1", name) + "%"]):
                if not (t and at and _seconds(at) < _seconds(t) - 3600):       # there before the mail was: another file with this name
                    hosts.setdefault(host, []).append((n, at))
            for host, seen in sorted(hosts.items()):
                yield rid, t, text, name, link, host, known, [n for n, _ in seen], next((at for _, at in seen if at), "")


_SHELLS = r"(?:\S*/)?(?:ba|z|da|k|fi|a)?sh(?:\s+-\w+)*|(?:\S*/)?su(?:\s+-\w*)*(?:\s+root)?"
_BECAME_ROOT = re.compile(r"\bsudo(?:\[\d+\])?:\s+(\S+) : .*?\bUSER=root ;.*?\bCOMMAND=(?:%s)\s*$|\bsu(?:-l)?(?:\[\d+\])?: .*session opened for user root(?:\(uid=0\))? by (\w[\w.\-]*)\(uid=[1-9]" % _SHELLS)
_SIGNED_IN = re.compile(r"\bAccepted \S+ for (\S+) from (\S+)")


def _became_root(db, owner, bad, struck):
    """Full rights on a computer right after a sign-in from an attacked computer or a bad address:
    (host, user, address, time, seconds between, record numbers, system)."""
    came, seen = {}, set()
    def origin(host, ip):
        home = owner.get(ip, "")
        return ip in bad or home in struck and home.lower() != host.lower()
    for rid, host, t, text in db.execute("SELECT id, host, time, text FROM records WHERE kind = 'log' AND time != '' AND (text LIKE '%Accepted %' OR text LIKE '%COMMAND=%' OR text LIKE '%session opened for user root%') ORDER BY time, id"):
        m = _SIGNED_IN.search(text)
        if m:
            if origin(host, m.group(2)):
                came[host, m.group(1)] = (t, rid, m.group(2))
                if m.group(1) == "root" and (host, "root", m.group(2)) not in seen:
                    seen.add((host, "root", m.group(2)))
                    yield host, "root", m.group(2), t, 0, [rid], "linux"
            continue
        m = _BECAME_ROOT.search(text)
        user = m and (m.group(1) or m.group(2))
        if user and (host, user) in came:
            at, first, ip = came[host, user]
            if _seconds(t) - _seconds(at) <= 3600 and (host, user, ip) not in seen:
                seen.add((host, user, ip))
                yield host, user, ip, t, int(_seconds(t) - _seconds(at)), [first, rid], "linux"
    # Windows writes event 4672 when the new session has administrator rights. Both events carry the number of the session.
    came = {}
    for rid, host, t, src, text in db.execute("SELECT id, host, time, src, text FROM records WHERE kind = 'event' AND (text LIKE 'Security event 4624:%' AND src != '' OR text LIKE 'Security event 4672:%') ORDER BY time, id"):
        who, number = re.search(r"\b%sUserName: ([^;]+)" % ("Target" if src else "Subject"), text), re.search(r"\b%sLogonId: ([^;]+)" % ("Target" if src else "Subject"), text)
        if not who or not number or who.group(1).endswith("$"):
            continue
        key = (host, number.group(1).strip().lower())
        if src:
            if origin(host, src):
                came[key] = (t, rid, src)
                continue
        # The two events are written in the same second, in either order.
        came.setdefault(("rights",) + key, (t, rid, who.group(1)))
    for key, (t, rid, user) in sorted(((k[1:], v) for k, v in came.items() if k[0] == "rights"), key=lambda x: x[1]):
        if key in came and abs(_seconds(came[key][0]) - _seconds(t)) <= 60 and (key[0], user, came[key][2]) not in seen:
            seen.add((key[0], user, came[key][2]))
            yield key[0], user, came[key][2], came[key][0], 0, [came[key][1], rid], "windows"


# Commands that write a file an attacker does not want to leave behind: (what is in it, level, pattern; the group is the file).
_PATH = r"[\"']?((?:[A-Za-z]:|\\|/|~|%%\w+%%|\$\w+|\.)[^\s\"';|>]*%s|[\w.\-]+%s)[\"']?"
_WROTE = [(what, level, re.compile(rx)) for what, level, rx in (
    ("the memory of the sign-in process, which holds passwords", "high", r"(?i)(?:lsass|comsvcs).*?[\s>]" + _PATH % ((r"\.(?:dmp|mdmp|dump|bin|txt|log|zip)",) * 2)),
    ("a copy of the Windows password store", "high", r"(?i)\breg(?:\.exe)?[\"']?\s+save\s+[\"']?(?:hklm|hkey_local_machine)\\(?:sam|system|security)[\"']?\s+" + _PATH % (("",) * 2)),
    ("a copy of the password database of the domain", "high", r"(?i)\b(?:copy|cp|esentutl|robocopy)\b.*ntds\.dit[\"']?\s+(?:/d\s+)?" + _PATH % (("",) * 2)),
    ("a copy of the Linux password file", "high", r"(?:\bcp\s+(?:-\w+\s+)*/etc/shadow-?\s+|/etc/shadow-?\s*>+\s*)" + _PATH % (("",) * 2)),
    ("files packed with a password", "medium", r"(?i)\b(?:7z\w*|rar|winrar)(?:\.exe)?[\"']?\s+a(?=.*\s-h?p)\s+(?:-\S+\s+)*" + _PATH % ((r"\.\w{2,4}",) * 2)))]
_DUMP_NAME = re.compile(r"(?i)((?:(?<![A-Za-z])[A-Za-z]:\\|/)[^;\"'|>]*[\\/]lsass[^\\/;\"'\s]*\.(?:dmp|mdmp|zip|7z|rar))")
_REMOVES = re.compile(r"(?i)^(?:del|erase|rm|unlink|shred|srm|remove-item|ri|sdelete(?:64)?)\s")


def _gone(kind, text):
    """The files a record says were deleted, or the whole command that deletes."""
    if "What: deleted" in text:
        return [m.group(1) for m in [re.search(r"\bPath: ([^;]+)", text)] if m]
    if kind in ("file change", "deleted file"):
        m = re.match(r"deleted: (.+?)(?:, before: .*| \([^()]*\), kept as .*)?$", text)
        return [m.group(1)] if m else []
    if re.search(r"Sysmon/Operational event 2[36]:", text):
        return [m.group(1) for m in [re.search(r"\bTargetFilename: ([^;]+)", text)] if m]
    return [line for line in _commands(kind, text) if _REMOVES.match(line)]


def _cleaned(db):
    """A file that an attack command wrote and that was deleted later: (host, path, what is in it, level, written, deleted, record numbers)."""
    wrote = {}
    for rid, host, t, kind, text in db.execute("SELECT id, host, time, kind, text FROM records WHERE kind IN ('command', 'audit', 'program start', 'collected', 'log', 'event', 'file change') AND "
                                               "(text LIKE '%lsass%' OR kind != 'file change' AND (text LIKE '%comsvcs%' OR text LIKE '%reg% save %' OR text LIKE '%ntds.dit%' OR text LIKE '%/etc/shadow%' "
                                               "OR text LIKE '%7z% a %' OR text LIKE '%rar% a %')) ORDER BY time = '', time, id"):
        lines = [text] if kind == "collected" else list(_commands(kind, text))
        for line in lines:
            for what, level, rx in _WROTE:
                m = rx.search(line)
                if m:
                    wrote.setdefault((host, m.group(1).lower()), (t, rid, m.group(1), what, level, kind))
        m = _DUMP_NAME.search(text)
        if m and not _gone(kind, text):
            wrote.setdefault((host, m.group(1).lower()), (t, rid, m.group(1), _WROTE[0][0], "high", kind))
        if len(wrote) >= 200:
            break
    short = lambda x: re.split(r"[\\/]", x.strip("\"' "))[-1].lower()
    wrote = {k: v for k, v in wrote.items() if re.search(r"[\\/]|\.\w{2,5}$", k[1]) and len(short(k[1])) > 2}
    if not wrote:
        return
    names, gone = {short(low) for _, low in wrote}, {}
    for n, host, at, kind, text in db.execute("SELECT id, host, time, kind, text FROM records WHERE kind IN ('file change', 'deleted file') AND text LIKE 'deleted:%' OR kind = 'collected' AND text LIKE '%What: deleted%' "
                                              "OR kind = 'event' AND (text LIKE '%Operational event 23:%' OR text LIKE '%Operational event 26:%') OR kind IN ('command', 'audit', 'program start', 'log', 'event') AND "
                                              "(text LIKE '%rm %' OR text LIKE '%del %' OR text LIKE '%erase %' OR text LIKE '%unlink %' OR text LIKE '%shred %' OR text LIKE '%remove-item %' OR text LIKE '%sdelete%')"):
        for g in _gone(kind, text):
            command = bool(_REMOVES.match(g))
            for part in re.split(r"[\s\"';]+", g)[1:] if command else [g]:
                if short(part) in names:
                    gone.setdefault((host, short(part)), []).append((at == "", at, n, part.lower(), command))
    for (host, low), (t, rid, path, what, level, kind) in sorted(wrote.items()):
        for _, at, n, g, command in sorted(gone.get((host, short(low)), [])):
            if t and at and at < t or not (t and at) and n <= rid:
                continue
            # The whole path, or a name without a folder in a command: it was typed in the folder itself.
            if g == low or g.endswith(("\\" + low, "/" + low)) or command and short(g) == g or short(low) == low:
                yield host, path, what, level, t, at, [rid, n]
                break


_HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_SYS = re.compile(r"(?i)((?:[a-z]:|\\systemroot|\\\?\?\\[a-z]:|system32)\\[^;\"'|<>*?]{0,200}?\.sys)\b")


def _listed(db):
    """Files that stand in the public lists of dangerous drivers and of remote control tools."""
    try:
        with gzip.open(os.path.join(HERE, "hawk_lists.json.gz"), "rb") as fh:
            lists = json.loads(fh.read(64 << 20).decode("utf-8"))
    except (OSError, ValueError, EOFError):
        return
    found = {}
    for rid, host, t, text in db.execute("SELECT id, host, time, text FROM records WHERE kind IN ('collected', 'event') AND text LIKE '%.sys%'"):
        for h in _HASH.findall(text):
            d = lists["drivers"].get(h.lower()[:20])
            p = _SYS.search(text) if d else None
            if p:
                row = found.setdefault((host, "bad driver" if d[1] else "driver", d[0], p.group(1)), [t, []])
                row[1].append(rid)
    remote = lists["remote"]
    for rid, host, name, path, t in db.execute("SELECT record, host, name, path, started FROM programs"):
        tool = remote.get(name.lower())
        if tool:
            row = found.setdefault((host, "remote", tool, path or name), [t, []])
            row[0] = min(x for x in (row[0], t) if x) if row[0] or t else ""
            row[1].append(rid)
    for (host, kind, what, path), (t, ids) in sorted(found.items()):
        yield host, kind, what, path, t, ids


def _later(seconds):
    return "%d seconds" % seconds if seconds < 120 else "%d minutes" % (seconds // 60) if seconds < 7200 else "%d hours" % (seconds // 3600) if seconds < 172800 else "%d days" % (seconds // 86400)


_UPLOADED = re.compile(r"(?i)(?:\"[A-Z]+ (?:https?://[^/ ]+)?|cs-uri-stem: )(/(?:[^/ ?\";]+/)*(?:uploads?|files|images?|img|media|attachments?|avatars?|tmp|temp)/(?:[^ ?\";]*/)?(?!index\.)[^/ ?\";]+\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx|cgi|pl))(?=[ ?\";])")
_SERVICES = r"(?:www-data|www|apache|httpd|nginx|tomcat\d*|wwwrun|nobody|mysql|postgres|redis|mongodb|jenkins|gitlab-www|elasticsearch|solr|ftp|daemon)"
_SWITCHED = [re.compile(x) for x in (r"\bsu(?:\[\d+\])?: Successful su for (?P<new>\S+) by (?P<old>%s)\b" % _SERVICES, r"\bsu(?:\[\d+\])?: \(to (?P<new>\S+)\) (?P<old>%s) on " % _SERVICES,
                                     r"\bsu(?:-l)?(?:\[\d+\])?: pam_unix\(su(?:-l)?:session\): session opened for user (?P<new>[\w.\-]+)(?:\(uid=\d+\))? by (?P<old>%s)\(uid=" % _SERVICES)]
_LOOKUP = re.compile(r"(?i)\bquery(?:\[\w+\])?:? (?:\(\S+\): query: )?([\w\-.+/=*]{30,255})\b(?:.*? from " + _IP + r")?|\bQueryName: ([\w\-.+/=*]{30,255})")
_LONG_NAMES = re.compile(r"(?i)\.(?:arpa|local|sophosxl\.net|mcafee\.com|avast\.com|avcdn\.net|cloudfront\.net|amazonaws\.com|akamai\w*\.net|akadns\.net|googlevideo\.com|spamhaus\.\w+|dnsbl\.\S+|trendmicro\.com|kaspersky\.com|office\.com|azure\.com|windows\.net|microsoft\.com)$")


def _tunnels(db):
    """Data hidden in the names of DNS questions: many long names, each asked once, below one domain."""
    asked = {}
    for rid, host, t, text in db.execute("SELECT id, host, time, text FROM records WHERE text LIKE '%query%' AND kind IN ('log', 'event', 'network', 'table row')"):
        m = _LOOKUP.search(text)
        name = m and (m.group(1) or m.group(3) or "").lower().strip(".")
        if not name or name.count(".") < 2 or _LONG_NAMES.search(name):
            continue
        parts = name.split(".")
        base = ".".join(parts[-3 if parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "gob") and len(parts) > 3 else -2:])
        r = asked.setdefault((m.group(2) or host, base), {"names": {}, "host": host, "first": t, "last": t, "ids": []})
        r["names"][name[:-len(base) - 1]] = 1
        r["first"], r["last"] = min(r["first"], t), max(r["last"], t)
        if len(r["ids"]) < 20:
            r["ids"].append(rid)
    for (who, base), r in sorted(asked.items()):
        size = sum(len(x) for x in r["names"])
        if len(r["names"]) >= 20 and size >= 40 * len(r["names"]):
            yield who, base, r, size


def judge(db, owner, bad, unplaced=(), struck=()):
    """Findings from the records alone. `owner`: address -> computer. `bad`: address -> IDs of findings that name it.
    `unplaced`: collected computers whose own address is not in the evidence."""
    out = []

    def add(prefix, key, host, title, severity, detail, tech, category, when, ids):
        out.append({"id": _number(prefix, key), "host": host, "title": title, "severity": severity, "detail": detail, "tech": tech,
                    "category": category, "time": when, "records": list(ids)[:20]})

    name = lambda ip: owner.get(ip) or ip
    # 1. Much data to one address on the internet
    big = {}
    for rid, t, a, b, port, sent, text in db.execute("SELECT id, time, src, dst, dport, sent, text FROM records WHERE sent > 0 AND src != '' AND dst != '' AND kind = 'network'"):
        if _inside(a) and _outside(b) and not re.search(r"(?i)\b(deny|denied|drop|block|reject)", text):
            r = big.setdefault((a, b), {"n": 0, "sum": 0, "first": t, "last": t, "ids": [], "port": port, "way": bool(re.search(r"(?i)sent|bytes_?out|out_?bytes|orig_", text))})
            r["n"] += 1
            r["sum"] += sent
            r["first"], r["last"] = min(r["first"], t), max(r["last"], t)
            r["ids"].append((sent, rid))
    for (a, b), r in sorted(big.items()):
        known = bad.get(b)
        if r["sum"] >= (50 << 20 if known else 1 << 30):
            ids = [i for _, i in sorted(r["ids"], reverse=True)]
            detail = "%s (%s) to %s port %s: %s in %d connection(s), %s to %s UTC." % (name(a), a, b, r["port"], size_text(r["sum"]), r["n"], r["first"], r["last"])
            detail += " The address is also in: %s." % ", ".join(known[:6]) if known else " The address is in no other finding."
            detail += " What was in it cannot be seen in this log." + ("" if r["way"] else " The log gives one size for both directions.")
            add("FLOW", a + b, name(a), "%s went from %s to %s%s" % (size_text(r["sum"]), name(a), b, ", an address in other serious findings" if known else ""),
                "critical" if known else "medium", detail, ["T1041" if known else "T1048"], "exfiltration", r["first"], ids)
    # 2. Computers that talked to a bad address
    talk = {}
    for rid, t, a, b in db.execute("SELECT id, time, src, dst FROM records WHERE kind = 'network' AND src != '' AND dst != ''"):
        if b in bad and _inside(a):
            r = talk.setdefault((a, b), [t, 0, []])
            r[0], r[1] = min(r[0], t), r[1] + 1
            r[2].append(rid)
    for (a, b), (t, n, ids) in sorted(talk.items()):
        if a not in owner:
            what, do = "a computer that was not collected", "Collect evidence from this computer."
            if unplaced:
                what, do = "an address of no known computer", "It can belong to %s: the evidence does not show the address of %s. If not, collect evidence from it." % (
                    " or ".join(unplaced[:4]), "that computer" if len(unplaced) == 1 else "those computers")
            add("TALK", a + b, a, "%s, %s, also talked to %s" % (a, what, b), "high",
                "%d connection(s) from %s to %s. The address is in: %s. %s" % (n, a, b, ", ".join(bad[b][:6]), do), ["T1071"], "command-and-control", t, ids)
    # 3. Password guessing in text logs, and whether it worked
    fails, wins = {}, {}
    for rid, host, t, src, user, text in db.execute("SELECT id, host, time, src, user, text FROM records WHERE src != '' AND (kind IN ('log','logon') AND "
                                                    "(text LIKE '%fail%' OR text LIKE '%accepted %' OR text LIKE '%4624%' OR text LIKE '%4625%' OR text LIKE 'Logon%') OR "
                                                    "kind = 'event' AND (text LIKE 'Security event 4624:%' OR text LIKE 'Security event 4625:%')) ORDER BY time"):
        low = text.lower()
        if low.startswith("security event "):
            who = re.search(r"TargetUserName: ([^;]+)", text)
            user, low = who.group(1) if who else user, low[:20]
        if "failed password" in low or "failed logon" in low or "4625" in low or "authentication failure" in low:
            fails.setdefault((host, src), []).append((t, rid, user))
        elif "accepted " in low or "4624" in low or low.startswith("logon,"):
            wins.setdefault((host, src), []).append((t, rid, user))
    for (host, src), f in sorted(fails.items()):
        if len(f) < 8:
            continue
        ok = [w for w in wins.get((host, src), []) if w[0] >= f[7][0]]
        users = sorted({u for _, _, u in f if u})
        title = "%d failed logons from %s" % (len(f), src) + (", then a successful logon as %s" % (ok[0][2] or "?") if ok else "")
        add("GUESS", host + src, host, title, "critical" if ok and _outside(src) else "high" if ok else "medium",
            "Accounts tried: %s. First %s, last %s UTC.%s" % (", ".join(users[:8]) or "?", f[0][0], f[-1][0], " Successful logon at %s UTC." % ok[0][0] if ok else " No successful logon from this address was seen after them."),
            ["T1110", "T1078"] if ok else ["T1110"], "credential-access", ok[0][0] if ok else f[0][0], ([ok[0][1]] if ok else []) + [i for _, i, _ in f])
    # 4. Many files renamed to the same new ending
    ends = {}
    for rid, host, t, text in db.execute("SELECT id, host, time, text FROM records WHERE kind = 'log' AND text LIKE '%rename%' ORDER BY time"):
        m = re.search(r"rename\w*\W+(?:\S*\|)*(\S+?)(?:\s*->\s*|\s+to\s+|\|)(\S+)", text)
        if m and m.group(2).startswith(m.group(1) + ".") and "/" not in m.group(2)[len(m.group(1)):]:
            ends.setdefault((host, m.group(2)[len(m.group(1)):].strip("'\",")), []).append((t, rid))
    for (host, end), r in sorted(ends.items()):
        if len(r) >= 20 and not re.match(r"(?i)\.(\d+|\d{4}-?\d\d-?\d\d.*|gz|xz|bz2|zst|zip|bak|old|orig|tmp|part)$", end):      # log rotation, backups
            add("RENAME", host + end, host, "%d files were renamed to end in %s (log of the file server)" % (len(r), end), "critical",
                "First %s, last %s UTC. Files that all get the same new ending within minutes are the main sign of ransomware." % (r[0][0], r[-1][0]), ["T1486"], "impact", r[0][0], [i for _, i in r])
    # 5. A mail whose attachment or linked file is on a computer
    for rid, t, text, file, link, host, known, ids, there in _mails(db, bad):
        who = [(re.search(r"(?:^mail |; )%s: (.*?)(?:; [a-z][a-z, ]+: |$)" % k, text) or ["", "?"])[1] for k in ("from", "to", "subject")]
        if any(f["id"] == _number("MAIL", host + file) for f in out):
            continue
        add("MAIL", host + file, host, "A mail %s %s, and that file is on this computer" % ("with a link to" if link else "with the attachment", file), "high" if known else "medium",
            'From %s to %s, subject "%s".%s%s%s' % (who[0], who[1], who[2], " Link: %s." % link if link else "", " Its address is also in: %s." % ", ".join(known[:6]) if known else "",
                                                     " The file is first seen on this computer at %s UTC." % there if there else ""),
            ["T1566.002" if link else "T1566.001"], "initial-access", t, [rid] + ids)
    # 6. Full rights right after a sign-in from an attacked computer
    for host, user, ip, t, gap, ids, system in _became_root(db, owner, bad, set(struck)):
        direct = system == "linux" and user == "root"
        add("ROOT", host + user + ip, host, "root signed in directly from %s" % name(ip) if direct else "%s became root %s after signing in from %s" % (user, _later(gap), name(ip)) if system == "linux" else
            "%s signed in with administrator rights from %s" % (user, name(ip)), "high",
            "The sign-in came from %s (%s), which has serious findings itself. From then on the whole computer could be changed. If nobody of the administrators worked there at that time, treat this account as taken over." % (name(ip), ip),
            ["T1548.003"] if system == "linux" and not direct else ["T1021.004" if direct else "T1078"], "lateral-movement" if direct else "privilege-escalation", t, ids)
    # 7. Traces of a theft removed
    for host, path, what, level, t, at, ids in _cleaned(db):
        gap = " %s after it was written" % _later(int(_seconds(at) - _seconds(t))) if t and at else " later"
        add("GONE", host + path.lower(), host, "%s was deleted%s" % (path[:120], gap), level,
            "The file held %s. Somebody who deletes it that soon has probably used or copied it and removes the trace." % what if t and at else "The file held %s. It was written and later deleted; the records name no times." % what,
            ["T1070.004"], "defense-evasion", at, ids)
    # 8. Drivers known to be dangerous, and programs that let somebody control the computer from outside
    for host, kind, what, path, t, ids in _listed(db):
        odd = bool(re.search(r"(?i)\\(temp|tmp|downloads?|appdata|public|programdata|perflogs|desktop|music|pictures)\\", path))
        if kind == "remote":
            add("REMOTE", host + what, host, "%s, a remote control tool, ran here" % what, "medium" if odd else "low",
                "Program: %s. Companies use such tools for support, and attackers install them to come back. Ask the IT team if it belongs here.%s" % (path, " It ran from a folder where normal installations do not put programs." if odd else ""),
                ["T1219"], "command-and-control", t, ids)
        else:
            bad = kind == "bad driver"
            add("DRIVER", host + path.lower(), host, "%s driver: %s" % ("Malicious" if bad else "Dangerous old", path[:120]), "critical" if bad else "high" if odd else "medium",
                ("The LOLDrivers list names this very file (%s) as a driver made for attacks." if bad else
                 "The LOLDrivers list names this very file (%s): a real driver with a known hole. Attackers bring such drivers along to switch off the protection. It can also belong to a tool that is installed here, for example for fans or lights.") % (what or "no name"),
                ["T1068", "T1685"], "privilege-escalation", t, ids)
    # 9. One account number with two names: a sign-in ticket that somebody wrote himself
    who = {}
    for rid, host, t, text in db.execute("SELECT id, host, time, text FROM records WHERE kind = 'event' AND text LIKE '%event 4624:%' AND text LIKE '%TargetUserSid: S-1-5-21-%' ORDER BY time"):
        sid, user = re.search(r"TargetUserSid: (S-1-5-21-[\d-]+)", text), re.search(r"TargetUserName: ([^;@]+)(?:;|$)", text)
        if sid and user and not user.group(1).strip().endswith("$"):
            who.setdefault(sid.group(1), {}).setdefault(user.group(1).strip().lower(), []).append((t, host, rid))
    for sid, names in sorted(who.items()):
        if len(names) < 2:
            continue
        spans = sorted((v[0][0], v[-1][0]) for v in names.values())
        mixed = any(a[1] >= b[0] for a, b in zip(spans, spans[1:]))         # a renamed account does not go back to its old name
        odd = min(names, key=lambda n: len(names[n]))
        t, host, _ = names[odd][0]
        add("TICKET", sid, host, "The account number of %s signed in under another name: %s" % (max(names, key=lambda n: len(names[n])), odd), "high" if mixed else "medium",
            "Account number: %s. Windows gives every account one name. A forged ticket (golden ticket) can carry any name. An account that was renamed looks the same." % sid,
            ["T1558.001"], "credential-access", t, [x[2] for n in names.values() for x in n[:5]])
    # 10. Who was behind an address that the VPN gave out
    vpn = {}
    for t, text in db.execute("SELECT time, text FROM records WHERE kind IN ('log', 'network') AND text LIKE '%pool returned IPv4=%' ORDER BY time"):
        m = re.search(r"([\w.@\-]+)/%s:\d+ .*?pool returned IPv4=%s" % (_IP, _IP), text)
        if m:
            vpn.setdefault(m.group(3), []).append((t, m.group(1), m.group(2)))

    def behind(ip, when):
        got = [x for x in vpn.get(ip, ()) if x[0] <= when] or vpn.get(ip, ())[:1]
        return " The VPN gave %s to the account %s, connected from %s, at %s UTC." % (ip, got[-1][1], got[-1][2], got[-1][0]) if got else ""
    # 11. A program that runs out of a folder for uploaded files
    shells = {}
    for rid, host, t, src, text in db.execute("SELECT id, host, time, src, text FROM records WHERE kind = 'web request' AND (text LIKE '%.php%' OR text LIKE '%.phtml%' OR text LIKE '%.phar%' OR text LIKE '%.jsp%' OR text LIKE '%.asp%' OR text LIKE '%.ashx%' OR text LIKE '%.cgi%' OR text LIKE '%.pl%') ORDER BY time, id"):
        m = _UPLOADED.search(text)
        if m and re.search(r'" 2\d\d |sc-status: 2\d\d', text):
            r = shells.setdefault((host, m.group(1)), {"n": 0, "first": t, "last": t, "ids": [], "src": {}})
            r["n"], r["last"] = r["n"] + 1, t
            r["ids"].append(rid)
            r["src"][src] = 1
    for (host, path), r in sorted(shells.items()):
        ips = [x for x in r["src"] if x]
        add("WEBSHELL", host + path, host, "A program in an upload folder of the website was run: %s" % path[-120:], "high",
            "%d request(s) from %s, %s to %s UTC; the web server answered with success. Visitors put pictures and documents into such a folder, a program there is usually a web shell of an attacker. Some badly built websites do this on purpose.%s" % (
                r["n"], ", ".join(ips[:5]) or "an unknown address", r["first"], r["last"], "".join(behind(x, r["first"]) for x in ips[:3])), ["T1505.003", "T1190"], "persistence", r["first"], r["ids"])
    # 12. The account of a service becomes a person or root
    turned = {}
    for rid, host, t, text in db.execute("SELECT id, host, time, text FROM records WHERE kind = 'log' AND (text LIKE '% su[%' OR text LIKE '% su: %' OR text LIKE '%(su:%' OR text LIKE '%(su-l:%') ORDER BY time, id"):
        m = next((m for m in (rx.search(text) for rx in _SWITCHED) if m), None)
        if m and m.group("new") != m.group("old"):
            turned.setdefault((host, m.group("old"), m.group("new")), []).append((t, rid))
    for (host, old, new), rows in sorted(turned.items()):
        add("SWITCH", host + old + new, host, "The service account %s became %s" % (old, new), "critical" if new == "root" else "high",
            "Seen %d time(s), first %s UTC. %s runs a service and never signs in as somebody else. It does when an attacker controls the service and knows the password of %s." % (len(rows), rows[0][0], old, new),
            ["T1548", "T1078.003"], "privilege-escalation", rows[0][0], [x[1] for x in rows])
    # 13. Data hidden in DNS names
    for who, base, r, size in _tunnels(db):
        home = owner.get(who) or r["host"]
        sample = max(r["names"], key=len)
        add("DNS", who + base, home, "Data was probably hidden in DNS names below %s" % base, "high" if len(r["names"]) >= 100 or size >= 10000 else "medium",
            "%s asked for %d different long names, together %s of text, %s to %s UTC. Example: %s.%s. Some security products and content networks also use long names." % (who or "This computer", len(r["names"]), size_text(size), r["first"], r["last"], sample[:120], base),
            ["T1048.003", "T1071.004"], "exfiltration", r["first"], r["ids"])
    # 14. Alarms of a network sensor (Suricata), one finding for each address that caused them
    alarms = {}
    for rid, host, t, src, dst, text in db.execute("SELECT id, host, time, src, dst, text FROM records WHERE kind = 'network' AND text LIKE '%event_type: alert%' ORDER BY time, id"):
        name, level = re.search(r"\bsignature\W+([^;,}\"]+)", text), re.search(r"\bseverity\W+(\d)", text)
        if name and level and level.group(1) == "1":
            r = alarms.setdefault((host, src), {"n": 0, "first": t, "last": t, "ids": [], "what": {}, "to": {}})
            r["n"], r["last"] = r["n"] + 1, t
            r["ids"].append(rid)
            r["what"][name.group(1).strip()] = r["what"].get(name.group(1).strip(), 0) + 1
            r["to"][dst] = 1
    for (host, src), r in sorted(alarms.items()):
        add("IDS", host + src, host, "The network sensor raised %d serious alarm(s) about %s" % (r["n"], src), "medium",
            "%d kind(s): %s. Towards %s. %s to %s UTC. An alarm shows an attempt, not that it worked.%s" % (len(r["what"]), "; ".join("%s (%d)" % x for x in sorted(r["what"].items(), key=lambda x: -x[1])[:8]), ", ".join(list(r["to"])[:5]), r["first"], r["last"], behind(src, r["first"])),
            ["T1595.002"], "reconnaissance", r["first"], r["ids"])
    # 15. AI assistants: dangerous commands, extra tools that are not what they seem, hidden orders
    acts = {}
    for rid, host, t, user, label, text, path in db.execute("SELECT r.id, r.host, r.time, r.user, r.label, r.text, f.path FROM records r LEFT JOIN files f ON f.id = r.file WHERE r.kind = 'AI assistant' AND r.label != '' ORDER BY r.time, r.id"):
        acts.setdefault((host, user) + tuple(label.split(":", 1)), []).append((t, rid, text, path or ""))
    for (host, user, what, kind), rows in sorted(acts.items()):
        t, ids, by = rows[0][0], [r[1] for r in rows], " of " + user if user else ""
        shown = " ".join(dict.fromkeys(r[2][:400] for r in rows[:3]))
        where = ", ".join(dict.fromkeys(r[3] for r in rows[:5]))
        if what == "danger":
            d = next(x for x in ai.DANGER if x[1] == kind)
            add("AIRUN", host + user + kind, host, "An AI assistant%s %s" % (by, d[2]), d[3], "%d time(s), first %s UTC. %s. Ask the person whether they wanted this, and read what the assistant was given just before. %s" % (len(rows), t or "at an unknown time", shown, ai.atlas(d[5])),
                d[4], {"theft": "exfiltration", "shell": "command-and-control"}.get(kind, "execution"), t, ids)
        elif what == "setup":
            p = next((p for r in rows for p in ai.check(r[2].split(": ", 2)[-1], "An AI assistant%s uses an extra tool or command" % by) if p[0] == kind), None)
            if p:
                add("AISET", host + user + kind, host, p[1], p[2], "%s. File: %s. The assistant starts it by itself and gives it the rights of the person. %s %s" % (shown, where, ai.atlas(p[4]), ai.atlas("AML.T0081")), p[3], "persistence", "", ids)
        else:
            level = "high" if kind in ("invisible", "theft", "shell") else "medium"
            words = {"invisible": "in letters that no screen shows", "blanks": "behind characters without width", "turned": "behind turned writing", "override": "that the person should not hear of"}.get(kind, "to do harm")
            add("AITEXT", host + user + kind, host, "Somebody gave an AI assistant%s orders %s" % (by, words), level,
                "%s. Where: %s. %s%s" % (shown, where, ai.atlas("AML.T0051.001"), " " + ai.atlas("AML.T0068") if kind in ("invisible", "blanks", "turned") else ""), ["T1698"] + (["T1027"] if kind in ("invisible", "blanks", "turned") else []), "execution", t, ids)
    # 16. New accounts and keys close to a serious event. Alone they are daily work of an administrator.
    serious = {}
    for f in out:
        if f["time"] and f["severity"] in ("high", "critical"):
            serious.setdefault(f["host"], []).append((_seconds(f["time"]), f))

    def near(host, t):
        got = sorted((abs(_seconds(t) - s), f["id"], f) for s, f in serious.get(host, ()) if abs(_seconds(t) - s) < 86400) if t else []
        return got[0][2] if got else None
    made = {}
    for rid, host, t, text in db.execute("SELECT id, host, time, text FROM records WHERE kind IN ('log', 'collected') AND (text LIKE '%new user: name=%' OR text LIKE '%SSH authorized_keys for %') ORDER BY kind DESC, time, id"):
        m = re.search(r"new user: name=([\w.@$\-]+), UID=(\d+).*?shell=([^,\s]*)", text)
        k = re.search(r"SSH authorized_keys for ([\w.@\-]+): (\d+) key", text)
        if m and int(m.group(2)) >= 1000 and not m.group(3).endswith(("nologin", "false")) or k:
            made.setdefault((host, "account" if m else "keys", (m or k).group(1)), (t, rid))
    for (host, what, who), (t, rid) in sorted(made.items()):
        f = near(host, t)
        if f and what == "account":
            add("NEWUSER", host + who, host, "The account %s was created close to other signs of an attack" % who, "medium", "Created %s UTC. Within one day of it: %s (%s). Ask who created it." % (t, f["title"], f["id"]), ["T1136.001"], "persistence", t, [rid])
        elif f:
            add("KEYS", host + who, host, "The SSH keys of %s were changed close to other signs of an attack" % who, "medium", "The key file was last changed %s UTC. Within one day of it: %s (%s). Every key in it opens the account without a password: check each one." % (t, f["title"], f["id"]),
                ["T1098.004"], "persistence", t, [rid])
    # 17. Somebody who looks around: many different questions about the computer in a row
    for n, (host, user, a, b, asked, ids, lines) in enumerate(looked_around(db)):
        again = any(f["id"] == _number("LOOK", host + user) for f in out)
        add("LOOK", host + user + (str(n) if again else ""), host, "Somebody looked around: %d different questions about this computer in a row%s" % (len(asked), ", as " + user if user else ""), "medium",
            "Asked: %s. Commands: %s. %s An administrator asks one or two of these; somebody who is new here asks all." % (
                ", ".join(asked), "; ".join(dict.fromkeys(x[:80] for x in lines[:12])), "First %s, last %s UTC." % (a, b) if a else "The history has no times."),
            ["T1082", "T1033", "T1087", "T1016", "T1057"], "discovery", a, ids)
    return out


def clock_differences(db):
    """The same connection seen by two computers: the difference between their clocks, in seconds."""
    seen, pairs = {}, {}
    for rid, host, t, src, sport, text in db.execute("SELECT id, host, time, src, sport, text FROM records WHERE sport > 1023 AND src != '' AND time != ''"):
        seen.setdefault((src, sport), []).append((host, t, rid, text))
    for rows in seen.values():
        first, last = {}, {}
        for host, t, rid, _ in sorted(rows, key=lambda r: r[1]):
            first.setdefault(host, (t, rid))
            last[host] = t
        # A port is used again after a while. Then nobody can tell which two entries belong together.
        hosts = sorted(h for h in first if _seconds(last[h]) - _seconds(first[h][0]) <= 120)
        for i, a in enumerate(hosts):
            for b in hosts[i + 1:]:
                d = _seconds(first[b][0]) - _seconds(first[a][0])
                if abs(d) < 86400:
                    pairs.setdefault((a, b), []).append((d, first[a][1], first[b][1]))
    out = []
    for (a, b), r in sorted(pairs.items()):
        r.sort()
        mid = r[len(r) // 2]
        if sum(1 for x in r if abs(x[0] - mid[0]) <= 30) * 3 < len(r) * 2:       # no common difference: chance, not a clock
            continue
        out.append({"a": a, "b": b, "seconds": int(mid[0]), "connections": len(r), "records": [mid[1], mid[2]]})
    return out


# ---- the whole case -------------------------------------------------------------------------

def build(root, out, evidence, logs, sigma=True, shifts=None, say=lambda s: None, days=DAYS, check=True, memory=()):
    """Read everything below `root` into `out`/records.db and return what was found.
    `evidence`: list of dicts with folder, host, collected_at, addresses, findings, kinds, shift. `memory`: saved results of memory images."""
    os.makedirs(out, exist_ok=True)
    target = os.path.join(out, "records.db")
    temp = target + ".new"
    if os.path.exists(temp):
        os.remove(temp)
    db = sqlite3.connect(temp)
    db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + _TABLE)
    hunt = logs.Hunt(logs.Rules(least="low")) if sigma else None
    rd = Reader(db, logs, hunt, say, days)
    owner, bad, latest = {}, {}, ""
    shifts = {k.lower(): v for k, v in (shifts or {}).items()}
    for e in evidence:
        rd.known_hosts.setdefault(e["host"].split(".")[0].lower(), e["host"])
        rd.done_by_tool |= {(e["host"], k) for k in e["kinds"]}
        latest = max(latest, e["collected_at"][:19] + "Z" if e["collected_at"] else "")
        for ip in e["addresses"]:
            owner[ip] = e["host"] if owner.get(ip, e["host"]) == e["host"] else "%s or %s" % (owner[ip], e["host"])
        for f in e["findings"]:
            for ip in set(re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)", f["text"])):
                if _outside(ip):
                    bad.setdefault(ip, []).append(f["id"])
    folders = [e["folder"] for e in evidence]
    for e in evidence:
        say("Reading %s" % e["host"])
        shift = shifts.get(e["host"].lower(), e.get("shift") or 0)
        rd.folder(e["folder"], root, e["host"], Clock(e["collected_at"][:19] + "Z" if e["collected_at"] else "", shift), [f for f in folders if f != e["folder"]])
        rd.flush()
    if os.path.realpath(root) not in {os.path.realpath(f) for f in folders}:     # the case can be one collection: it was read already
        say("Reading other logs")
        rd.places = log_folders(root, folders)
        rd.folder(root, root, "", Clock(latest), folders)
        rd.flush()
    for path in memory:
        say("Reading the results of a memory image")
        rd.disk(path, os.path.relpath(path, root).replace(os.sep, "/"), "", Clock(latest))
        rd.flush()
    db.executescript("CREATE INDEX t ON records(time); CREATE INDEX h ON records(host, kind); CREATE INDEX f ON records(file); CREATE INDEX p ON programs(host, pid); CREATE INDEX s ON sockets(host, pid);")
    say("Judging %d records" % rd.count)
    placed = {e["host"] for e in evidence if e["addresses"]}
    found = [] if not check else judge(db, owner, bad, sorted({e["host"] for e in evidence} - placed), {e["host"] for e in evidence if e["findings"]})
    clocks = clock_differences(db) if check else []
    rules = []
    if hunt:
        for host, doc in logs.documents(hunt):
            rules.append((rd.same_host(host) if host else "", doc))
    files = [dict(zip(("path", "host", "size", "kind", "status", "records", "reason"), r)) for r in db.execute("SELECT path, host, size, kind, status, records, reason FROM files ORDER BY id")]
    db.executemany("INSERT INTO about VALUES(?,?)", [("version", VERSION), ("days", str(days))])
    db.commit()
    db.close()
    os.replace(temp, target)
    return {"findings": found, "clocks": clocks, "rules": rules, "files": files, "records": rd.count, "full": rd.full}


def tell(folder, files, reasons):
    """Another tool has looked at files that this one leaves closed. `reasons`: path -> what it found."""
    db = sqlite3.connect(os.path.join(folder, "records.db"))
    try:
        for f in files:
            if f["path"] in reasons and f["status"] == CLOSED:
                f["status"], f["reason"] = READ, reasons[f["path"]]
                db.execute("UPDATE files SET status = ?, reason = ? WHERE path = ?", (READ, f["reason"], f["path"]))
        db.commit()
    finally:
        db.close()


# ---- reading the store --------------------------------------------------------------------------

_SHOW = "SELECT r.id, r.host, r.time, r.kind, r.user, f.path, r.pos, r.text, r.sure FROM records r LEFT JOIN files f ON f.id = r.file"


def pattern(text):
    """A regular expression of the analyst, or an error in plain words. Some patterns would run for hours; those are refused."""
    if len(text) > 300:
        raise ValueError("The pattern is longer than 300 characters.")
    plain = re.sub(r"\\.|\[(?:\\.|[^\]\\])*\]", "x", text)
    if re.search(r"\([^()]*[*+}|][^()]*\)\s*(?:[*+]|\{\d*,)", plain) or len(re.findall(r"[*+]|\{\d*,\d*\}", plain)) > 3:
        raise ValueError("This pattern could run for hours. Use at most three of * and +, and no repeat of a group that holds a choice or another repeat.")
    try:
        return re.compile(text, re.I)
    except (re.error, OverflowError, RecursionError) as exc:
        raise ValueError("This is no valid pattern: %s" % exc)


class Store:
    """Read-only access to the records of a case. `good`: a list of known files, to leave their records out."""
    SECONDS = 25                                        # longest search with a pattern

    def __init__(self, path, good=""):
        if not os.path.isfile(path):
            raise ValueError("The case has not been analysed yet.")
        self.path, self.good = path, good if good and os.path.isfile(good) else ""
        try:
            old = self._all("SELECT value FROM about WHERE name = 'version'") != [(VERSION,)]
        except sqlite3.Error:
            old = True
        if old:
            raise ValueError("The case was read by an older version.")

    def _all(self, sql, args=(), match=None):
        db = sqlite3.connect("file:%s?mode=ro" % _url(self.path), uri=True)
        try:
            if self.good:
                db.execute("ATTACH ? AS known", ("file:%s?mode=ro" % _url(self.good),))
            if match:
                end = time.monotonic() + self.SECONDS

                def rx(text):
                    if time.monotonic() > end:
                        raise ValueError("late")
                    return 1 if match.search(text or "") else 0
                db.create_function("rx", 1, rx)
            return db.execute(sql, args).fetchall()
        except sqlite3.OperationalError as exc:
            if match and "user-defined" in str(exc):
                raise ValueError("The search with this pattern took longer than %d seconds. Choose a computer, a kind or a time as well." % self.SECONDS)
            raise
        finally:
            db.close()

    @staticmethod
    def _row(r):
        out = dict(zip(("record", "host", "time", "kind", "user", "file", "place", "text"), r[:8]))
        out["record"] = "R%d" % r[0]
        if not r[8]:
            out["time_note"] = "The log names no time zone. Read as UTC."
        return out

    def _where(self, words=(), host="", kind="", after="", before="", user="", match=None, hide=False, like=0, numbers=None):
        where, args = [], []
        for w in words:
            where.append("(r.text LIKE ? ESCAPE '\\' OR f.path LIKE ? ESCAPE '\\')")
            args += ["%" + re.sub(r"([%_\\])", r"\\\1", w) + "%"] * 2
        for col, v, op in (("r.host", host, "= ? COLLATE NOCASE"), ("r.kind", kind, "= ?"), ("r.time", after, ">= ?"), ("r.time", before, "<= ?")):
            if v:
                where.append("%s %s" % (col, op))
                args.append(v)
        if before and not after:
            where.append("r.time != ''")
        if user:
            where.append("r.user LIKE ? ESCAPE '\\'")
            args.append("%" + re.sub(r"([%_\\])", r"\\\1", user) + "%")
        if numbers is not None:
            where.append("r.id IN (%s)" % ",".join(str(int(n)) for n in numbers))
        if like:                                        # the records folded into one line with this one
            row = self._all("SELECT host, kind, label, file, substr(time,1,16) FROM records WHERE id = ?", [like])
            if not row:
                raise ValueError("There is no such record.")
            where += ["r.host = ?", "r.kind = ?", "r.label = ?", "(r.label != '' OR r.file = ?)", "substr(r.time,1,16) = ?"]
            args += list(row[0])
            if row[0][4]:                               # the index on time finds them at once
                where.append("r.time BETWEEN ? AND ?")
                args += [row[0][4], row[0][4] + "~"]
        if hide and self.good:
            where.append("NOT (r.sha != '' AND r.sha IN (SELECT sha FROM known.good))")
        if match:                                       # last: everything else is quicker
            where.append("rx(r.text)")
        return " WHERE " + " AND ".join(where) if where else "", args

    def numbered(self, host, time, places):
        """The records with these numbers in their log, at this second."""
        marks = ",".join("?" * len(places))
        return [self._row(r) for r in self._all(_SHOW + " WHERE r.time = ? AND r.host = ? COLLATE NOCASE AND r.pos IN (%s) ORDER BY r.id LIMIT 20" % marks, [time, host] + list(places))]

    def search(self, words=(), host="", kind="", after="", before="", limit=50, skip=0, **more):
        """(number of hits, rows in order of time)"""
        cond, args = self._where(words, host, kind, after, before, **more)
        match = more.get("match")
        total = self._all("SELECT count(*) FROM records r LEFT JOIN files f ON f.id = r.file" + cond, args, match)[0][0]
        order = " ORDER BY r.time = '', r.time, r.id LIMIT ? OFFSET ?"
        return total, [self._row(r) for r in self._all(_SHOW + cond + order, args + [limit, skip], match)]

    def folded(self, words=(), host="", kind="", after="", before="", limit=50, skip=0, **more):
        """Records of the same kind in the same minute as one line: (lines, records, rows). Each row says how many it stands for."""
        cond, args = self._where(words, host, kind, after, before, **more)
        match = more.get("match")
        group = (" FROM records r LEFT JOIN files f ON f.id = r.file" + cond +
                 " GROUP BY r.host, r.kind, r.label, CASE r.label WHEN '' THEN r.file ELSE 0 END, substr(r.time,1,16)")
        lines, total = self._all("SELECT count(*), coalesce(sum(n), 0) FROM (SELECT count(*) AS n%s)" % group, args, match)[0]
        rows = self._all("SELECT min(r.id), count(*), min(r.time), max(r.time), r.label%s ORDER BY min(r.time) = '', min(r.time), min(r.id) LIMIT ? OFFSET ?" % group, args + [limit, skip], match)
        full = {r["record"]: r for r in self.get([r[0] for r in rows])}
        out = []
        for i, n, first, last, label in rows:
            out.append(dict(full["R%d" % i], count=n, time=first, last=last, label=label))
        return lines, total, out

    def hidden(self, **what):
        """How many records of known files a search leaves out."""
        if not self.good:
            return 0
        what = {k: v for k, v in what.items() if k not in ("hide", "limit", "skip")}
        cond, args = self._where(**what)
        cond += (" AND " if cond else " WHERE ") + "r.sha != '' AND r.sha IN (SELECT sha FROM known.good)"
        return self._all("SELECT count(*) FROM records r LEFT JOIN files f ON f.id = r.file" + cond, args, what.get("match"))[0][0]

    def users(self):
        return [r[0] for r in self._all("SELECT DISTINCT user FROM records WHERE user != ''")]

    def programs(self, host):
        names = ("record", "seen", "pid", "parent", "parent_name", "name", "path", "command", "user", "started", "sha", "signed", "file")
        return [dict(zip(names, r)) for r in self._all("SELECT p.record, p.seen, p.pid, p.parent, p.parent_name, p.name, p.path, p.command, p.user, p.started, p.sha, p.signed, f.path FROM programs p "
                                                       "JOIN records r ON r.id = p.record LEFT JOIN files f ON f.id = r.file WHERE p.host = ? COLLATE NOCASE ORDER BY p.started, p.record", [host])]

    def program_hosts(self):
        return [r[0] for r in self._all("SELECT DISTINCT host FROM programs WHERE host != '' ORDER BY host")]

    def sockets(self, host):
        names = ("record", "pid", "name", "time", "src", "sport", "dst", "dport", "state", "file")
        return [dict(zip(names, r)) for r in self._all("SELECT s.record, s.pid, s.name, s.time, s.src, s.sport, s.dst, s.dport, s.state, f.path FROM sockets s JOIN records r ON r.id = s.record LEFT JOIN files f ON f.id = r.file "
                                                       "WHERE s.host = ? COLLATE NOCASE ORDER BY s.record", [host])]

    def each(self):
        """Every record once: (number, host, time, kind, text). For checks that look at everything."""
        db = sqlite3.connect("file:%s?mode=ro" % _url(self.path), uri=True)
        try:
            for r in db.execute("SELECT id, host, time, kind, text FROM records"):
                yield r
        finally:
            db.close()

    def get(self, numbers, around=0):
        """Records by number, with their neighbours in the same file when asked."""
        out = []
        for n in numbers:
            row = self._all(_SHOW + " WHERE r.id = ?", [n])
            if not row:
                continue
            if around:
                f = self._all("SELECT file FROM records WHERE id = ?", [n])[0][0]
                out += [self._row(r) for r in self._all(_SHOW + " WHERE r.file = ? AND r.id BETWEEN ? AND ? ORDER BY r.id", [f, n - around, n + around])]
            else:
                out.append(self._row(row[0]))
        return out

    def people(self):
        """Every account name in the records, without the machine or domain in front of it."""
        out = set()
        for (u,) in self._all("SELECT DISTINCT user FROM records WHERE user != ''"):
            name = u.split("\\")[-1].split("@")[0].strip()
            if len(name) > 2 and re.search(r"[^\W\d]", name) and not re.match(r"S-1-\d|(LOCAL|NETWORK) SERVICE$|(DWM|UMFD)-\d+$", name):
                out.add(name)
        return out

    def at(self, path, place, time=""):
        """The records at one place of a file. With their time it is found at once, also in a file with a million lines."""
        ids = self._all("SELECT id FROM files WHERE path = ?", [path])
        if not ids:
            return []
        if time:
            return [self._row(r) for r in self._all(_SHOW + " WHERE r.time = ? AND +r.file = ? AND r.pos = ?", [time, ids[0][0], place])]
        return [self._row(r) for r in self._all(_SHOW + " WHERE r.file = ? AND r.pos = ?", [ids[0][0], place])]

    def files(self, status=""):
        return [dict(zip(("path", "host", "size", "kind", "status", "records", "reason"), r)) for r in self._all(
            "SELECT path, host, size, kind, status, records, reason FROM files" + (" WHERE status = ?" if status else "") + " ORDER BY id", [status] if status else [])]

    def kinds(self):
        return [{"host": h, "kind": k, "records": n, "first": a or "", "last": b or ""} for h, k, n, a, b in self._all(
            "SELECT host, kind, count(*), min(nullif(time,'')), max(nullif(time,'')) FROM records GROUP BY host, kind ORDER BY host, count(*) DESC")]


def _url(path):
    from urllib.request import pathname2url
    return pathname2url(os.path.abspath(path))
