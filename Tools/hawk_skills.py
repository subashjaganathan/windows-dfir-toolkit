"""Skills for a case that was read: check the suspicious files for malware, link events into one story,
give one score with its reasons, and guide an analyst (or an AI assistant) step by step.

Everything here is fixed rules on saved evidence: no network, no AI, nothing is run. Standard library only.
"""

import csv
import hashlib
import importlib.util
import io
import json
import os
import queue
import re
import subprocess
import sys
import tarfile
import threading
import time
import zipfile

core = records = case = None            # hawk_core, hawk_records, hawk_case: set by hawk_core

SCANS = "scans.json"                    # in the case folder: results by SHA-256, so a file is scanned once
MAX_FILE = 64 << 20
MAX_FILES = 1500
MAX_SHARED = 4 << 20
FILE_SECONDS = 90
_COPY = re.compile(r"(?i)(^|/)(SuspectFiles_[^/]*/[^/]+\.suspect|DeletedFiles_[^/]*/.+\.deleted|LiveFiles_[^/]*/deleted/[^/]+\.deleted)$")
_SCRIPT = re.compile(r"(?i)\.(ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|sh|php\d?|phtml|jspx?|aspx?|ashx|cgi|pl|py)$")
_WHERE = re.compile(r"(?i)(^|[/!])(tmp|temp|var/tmp|dev/shm|downloads|appdata|www|srv|inetpub|public)/")
_BAD = {"Malicious": "high", "Likely Malicious": "high", "Suspicious": "low"}


# ---- 1. malware check of the files in a case --------------------------------------------------

def scanner():
    """(command, folder to start in) of Hawk Malware Scan on this computer, or None."""
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.isfile(os.path.join(here, "worker.py")):                     # this file is part of the scanner
        return [sys.executable, "-m", "hawk_malware_scan.worker"], os.path.dirname(here)
    # Next to this toolkit, as in the USB kit or when all three were downloaded into one folder.
    up = os.path.dirname(here)
    for folder in (os.path.join(up, "hawk-malware-scan"), os.path.join(os.path.dirname(up), "hawk-malware-scan")):
        if os.path.isfile(os.path.join(folder, "hawk_malware_scan", "worker.py")):
            return [sys.executable, "-m", "hawk_malware_scan.worker"], folder
    if importlib.util.find_spec("hawk_malware_scan"):
        return [sys.executable, "-m", "hawk_malware_scan.worker"], None
    return None


class Worker:
    """One scanner process. A file that takes too long costs the process, not the case."""

    def __init__(self, command, folder):
        self.command, self.folder, self.proc = command, folder, None

    def _start(self):
        # No bytecode is written: the toolkit can lie on a write-protected stick.
        self.proc = subprocess.Popen(self.command, cwd=self.folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8"))
        self.answers = queue.Queue()
        threading.Thread(target=self._listen, args=(self.proc, self.answers), daemon=True).start()
        first = self._wait(60)
        if not first or "ready" not in first:
            self.close()
            raise OSError("the scanner did not start")

    @staticmethod
    def _listen(proc, answers):
        for line in iter(proc.stdout.readline, b""):
            answers.put(line)
        answers.put(b"")

    def _wait(self, seconds):
        try:
            line = self.answers.get(timeout=seconds)
            return json.loads(line.decode("utf-8")) if line else None
        except (queue.Empty, ValueError):
            return None

    def scan(self, name, data, seconds=FILE_SECONDS):
        if not self.proc:
            self._start()

        def send(pipe):
            try:
                pipe.write(json.dumps({"name": name, "size": len(data)}).encode() + b"\n")
                pipe.write(data)
                pipe.flush()
            except (OSError, ValueError):
                pass                                    # the missing answer tells the rest
        threading.Thread(target=send, args=(self.proc.stdin,), daemon=True).start()
        out = self._wait(seconds)
        if out is None:
            ended = self.proc.poll() is not None
            self.close()
            return {"error": "the scanner stopped at this file" if ended else "not finished after %d seconds" % seconds}
        return out

    def close(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()
            for pipe in (self.proc.stdin, self.proc.stdout):
                try:
                    pipe.close()
                except OSError:
                    pass
        self.proc = None


def _utc(stamp):
    """2027-01-01 07:35:05.37 -0500 as UTC."""
    return records.Clock().find(re.sub(r"(:\d\d)[.,]\d+ ", r"\1 ", str(stamp or "")))[0]


def _set_back(modified, changed):
    """The day a file claims to be from, when its content date lies more than 30 days before the file was put there."""
    a, b = _utc(modified), _utc(changed)
    return a[:10] if a and b and records._seconds(b) - records._seconds(a) > 30 * 86400 else ""


def _origins(folder):
    """Copy -> what the collector wrote about it: original path, reasons, signature."""
    out = {}
    for n in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        full = os.path.join(folder, n)
        low = n.lower()
        if low.startswith(("suspect_files_", "deleted_files_", "live_files_")) and low.endswith(".json") and not low.endswith(".hash.json") and not os.path.islink(full):
            try:
                doc = core._read_json(full)
            except (OSError, ValueError):
                continue
            stamp = "DeletedFiles_" + os.path.basename(str(doc.get("OutputDirectory") or "").replace("\\", "/")).split("_", 1)[-1] if isinstance(doc, dict) else ""
            for r in (doc.get("Files") or []) if isinstance(doc, dict) else []:
                if isinstance(r, dict) and r.get("SavedAs"):
                    saved = str(r["SavedAs"]).replace("\\", "/")
                    what = {"path": str(r.get("Path") or ""), "why": [str(w) for w in r.get("Why") or []] or ["deleted"], "signature": str(r.get("Signature") or ""), "source": str(r.get("Source") or ""),
                            "time": str(r.get("CreatedUtc") or "")}
                    for key in (saved, stamp + "/" + saved):
                        old = out.setdefault(key, what)
                        if old is not what and what["path"] and what["path"] not in old.setdefault("also", []) and what["path"] != old["path"]:
                            old["also"].append(what["path"])
                            old["why"] = sorted(set(old["why"]) | set(what["why"]))
            for f in (doc.get("findings") or []) if isinstance(doc, dict) else []:
                data = f.get("data") if isinstance(f, dict) and isinstance(f.get("data"), dict) else {}
                if data.get("saved_as"):
                    out[str(data["saved_as"])] = {"path": str(data.get("path") or ""), "why": ["running", "deleted"], "signature": "", "source": "", "time": ""}
                for line in str(data.get("saved") or "").splitlines():
                    m = re.match(r"PID (\d+) (\w+) \d+ bytes sha256:\w* (.+) -> (\S+)$", line)
                    if m and data.get("folder"):
                        out.setdefault("%s/%s" % (data["folder"], m.group(4)), {"path": m.group(3), "why": ["in use", "deleted"], "signature": "", "source": "", "time": ""})
        elif low.startswith("suspectfiles_") and os.path.isfile(os.path.join(full, "suspect_files.tsv")):
            with open(os.path.join(full, "suspect_files.tsv"), encoding="utf-8", errors="replace", newline="") as fh:
                for r in csv.DictReader(fh, delimiter="\t", quoting=csv.QUOTE_NONE):
                    if r.get("saved_as") and r.get("path"):
                        out[r["saved_as"]] = {"path": r["path"], "why": (r.get("why") or "").split("+"), "signature": {"changed": "differs from its package", "unowned": "belongs to no package"}.get(r.get("package"), ""),
                                              "source": "", "time": _utc(r.get("changed") or r.get("modified")), "set_back": _set_back(r.get("modified"), r.get("changed"))}
    return out


def _inside(shown):
    """The path a file had on its computer, when an archive kept it."""
    m = re.search(r"(?i)(?:raw|path)_files_[^/!]*\.tar\.gz!(.+)$", shown)
    return "/" + m.group(1).lstrip("./") if m else ""


_GIVEN = re.compile(r"(?i)(^|/)[^/]*(suspicious|suspect|malware|malicious|samples?|quarantine)[^/]*/[^/]+$")


def wanted(files):
    """Files of the case that the malware scanner should look at, most telling first."""
    out = []
    for f in files:
        path, size = f["path"], f["size"] or 0
        if not 0 < size <= MAX_FILE or f["reason"].startswith("The sealed copy") or f["kind"] in ("passwords or keys", "checksum list", "result of the tool", "rules for an AI assistant", "settings of an AI assistant", "protocol of an AI assistant"):
            continue
        if f["kind"] == "other binary file" and size > MAX_SHARED and "_memfd_" in path:
            continue                                            # shared memory of sound and graphics services, no program
        if _COPY.search(path):
            rank = 0 if "SuspectFiles_" in path or "LiveFiles_" in path else 2
        elif _GIVEN.search(path) and f["kind"] != "log":      # a person put these files into a folder for suspicious files
            rank = 0
        elif f["kind"] in ("program", "document or package") or path.lower().endswith((".eml", ".msg")):
            rank = 1
        elif _SCRIPT.search(path) and _WHERE.search(path):
            rank = 1
        else:
            continue
        out.append((rank, path, f))
    out.sort(key=lambda x: (x[0], x[1]))
    return [f for _, _, f in out]


def _contents(root, files):
    """(file, bytes or None) for each file, archives opened once. Read only."""
    plain = [f for f in files if "!" not in f["path"]]
    packed = {}
    for f in files:
        if "!" in f["path"]:
            box, _, inner = f["path"].partition("!")
            packed.setdefault(box, {})[inner] = f
    for f in plain:
        try:
            with open(os.path.join(root, *f["path"].split("/")), "rb") as fh:
                yield f, fh.read(MAX_FILE + 1)
        except OSError:
            yield f, None
    for box, inner in packed.items():
        full, left = os.path.join(root, *box.split("/")), dict(inner)
        try:
            if zipfile.is_zipfile(full):
                with zipfile.ZipFile(full) as z:
                    for i in z.infolist():
                        if i.filename in left and i.file_size <= MAX_FILE and not i.flag_bits & 1:
                            yield left.pop(i.filename), z.read(i)
            else:
                with tarfile.open(full, "r|*") as t:
                    for m in t:
                        if m.name in left and m.isfile() and m.size <= MAX_FILE:
                            src = t.extractfile(m)
                            yield left.pop(m.name), src.read() if src else None
        except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, tarfile.TarError, zipfile.BadZipFile):
            pass
        for f in left.values():                         # damaged, or an archive in an archive
            yield f, None


_SUMS = re.compile(r"(?i)/raw_files_[^/!]*\.tar\.gz!(?:\./)?var/lib/dpkg/info/[^/]+\.md5sums$")
_ODD_PLACE = re.compile(r"^/(?:tmp|var/tmp|dev/shm|run/shm)/|/\.[^/]+(?:/|$)")


def _md5(data):
    """Debian writes MD5 into its package lists. Some hardened systems do not offer it: then nothing matches."""
    try:
        return hashlib.md5(data).digest()
    except ValueError:
        return b""


def packages(root, files):
    """{computer: {MD5: path}} of every file as its Debian package installed it. The lists come from the evidence, so an attacker with
    root rights could have changed them. They tell what needs no check, never that a computer is clean."""
    out = {}
    lists = [f for f in files if _SUMS.search(f["path"])]
    for f, data in _contents(root, lists):
        mine = out.setdefault(f["host"], {})
        for line in (data or b"").decode("utf-8", "replace").splitlines():
            m = re.match(r"([0-9a-f]{32})  (\S.*)$", line)
            if m:
                mine.setdefault(bytes.fromhex(m.group(1)), "/" + m.group(2))
    return out


def _renamed(rows):
    """Findings: a system program that was copied to an unusual place under another name."""
    out, seen = [], set()
    for r in rows:
        mine, name = r["path"].rsplit("/", 1)[-1], r.get("copy_of", "").rsplit("/", 1)[-1]
        if not r.get("copy_of") or not _ODD_PLACE.search(r["path"]) or (r["host"], r["path"]) in seen:
            continue
        seen.add((r["host"], r["path"]))
        active = [w for w in r["why"] if w in ("running", "autostart")]
        out.append({"id": "COPY-%s" % hashlib.sha256(("%s|%s" % (r["host"], r["path"])).encode()).hexdigest()[:6].upper(), "host": r["host"], "severity": "high" if active else "medium",
                    "title": "%s is a copy of the system program %s under another name%s" % (r["path"][-120:], name, " (%s)" % " and ".join({"running": "it was running", "autostart": "it starts by itself"}[w] for w in active) if active else ""),
                    "detail": "The content is exactly that of %s, as its package installed it. SHA-256: %s. The program itself is harmless. Attackers copy tools such as a shell or a download program and rename them, so that lists of running programs look normal. Copy in the evidence: %s." % (r["copy_of"], r["sha256"], r["file"]) + (" The date of the file was set back to %s." % r["set_back"] if r.get("set_back") else ""),
                    "tech": ["T1036.003"] + ["T1070.006"] * bool(r.get("set_back")), "category": "defense-evasion", "time": r["time"], "time_kind": "file changed", "records": []})
    return out


def check_files(root, out, files, hosts, say=lambda s: None, limit=MAX_FILES, workers=0):
    """Scan the suspicious files of a case. `files`: rows of the file list. `hosts`: computer -> evidence folder.
    Returns {"state", "text", "files": [...], "findings": [...]}. Results are kept, so reading the case again is quick."""
    todo = wanted(files)
    if not todo:
        return {"state": "nothing", "text": "The case holds no programs, scripts, documents or mails to check. Put a suspicious file into a folder named suspicious-files and read the case again.", "files": [], "findings": []}
    use = scanner()
    if not use:
        return {"state": "no scanner", "text": "%d file(s) were not checked for malware: Hawk Malware Scan is not on this computer. Put its folder next to this toolkit and read the case again." % len(todo), "files": [], "findings": []}
    keep = os.path.join(out, SCANS)
    try:
        known = core._read_json(keep) if os.path.isfile(keep) and not os.path.islink(keep) else {}
        known = known if isinstance(known, dict) and known.get("version") == core.CORE_VERSION else {}
    except (OSError, ValueError):
        known = {}
    done = known.get("files") if isinstance(known.get("files"), dict) else {}
    origins = {h: _origins(folder) for h, folder in hosts.items()}
    rows, jobs, by_sha, unread = [], queue.Queue(maxsize=8), {}, 0
    lock, broken = threading.Lock(), []

    def work():
        w = Worker(*use)
        while True:
            job = jobs.get()
            if job is None:
                w.close()
                return
            sha, name, data = job
            try:
                got = w.scan(name, data)
            except OSError as exc:
                broken.append(str(exc))
                got = {"error": "the scanner did not start"}
            with lock:
                if "error" not in got:
                    done[sha] = got
                by_sha[sha] = got
                if len(by_sha) % 25 == 0:
                    say("Checking files for malware: %d of about %d" % (len(by_sha), min(limit, len(todo))))

    team = [threading.Thread(target=work, daemon=True) for _ in range(workers or max(1, min(4, (os.cpu_count() or 2) // 2)))]
    for t in team:
        t.start()
    known_good, as_installed, looked = packages(root, files), 0, 0
    say("Checking %d files for malware" % min(limit, len(todo)))
    for f, data in _contents(root, todo):
        if data is None or len(data) > MAX_FILE:
            unread += 1
            continue
        sha = hashlib.sha256(data).hexdigest()
        host = f["host"]
        folder = hosts.get(host)
        base = os.path.relpath(folder, root).replace(os.sep, "/") if folder else ""
        inner = f["path"][len(base) + 1:] if base not in ("", ".") else f["path"]
        about = origins.get(host, {}).get(inner) or {}
        was = about.get("path") or _inside(f["path"])
        twin = known_good.get(host, {}).get(_md5(data), "") if was and known_good else ""
        if twin and twin.rsplit("/", 1)[-1] == was.rsplit("/", 1)[-1] and not _ODD_PLACE.search(was):
            as_installed += 1
            continue
        looked += 1
        if looked > limit:
            continue
        rows.append({"file": f["path"], "host": host, "sha256": sha, "size": len(data), "path": was, "also": about.get("also", [])[:10], "why": about.get("why", []), "signature": about.get("signature", ""),
                     "source": about.get("source", ""), "time": about.get("time", "")})
        if about.get("set_back"):
            rows[-1]["set_back"] = about["set_back"]
        if twin and data[:4] == b"\x7fELF" and twin.rsplit("/", 1)[-1] != was.rsplit("/", 1)[-1]:
            rows[-1]["copy_of"] = twin
        if sha in done:
            by_sha[sha] = done[sha]
        elif sha not in by_sha:
            by_sha[sha] = {"error": "not finished"}
            name = (was or f["path"]).replace("\\", "/").rsplit("/", 1)[-1]
            jobs.put((sha, re.sub(r"\.(suspect|deleted)$", "", name), data))
    for _ in team:
        jobs.put(None)
    for t in team:
        t.join()
    for r in rows:
        r.update(by_sha[r["sha256"]])
    _write(keep, {"version": core.CORE_VERSION, "files": done})
    counts = {}
    for r in rows:
        counts[r.get("verdict") or "not checked"] = counts.get(r.get("verdict") or "not checked", 0) + 1
    text = "%d file(s) checked for malware without running them: %s." % (len(rows), ", ".join("%d %s" % (n, v.lower()) for v, n in sorted(counts.items(), key=lambda x: -x[1])))
    if unread:
        text += " %d could not be read." % unread
    if as_installed:
        text += " %d more are exactly as their package installed them and were not checked." % as_installed
    if looked > limit:
        text += " %d more were left out because of the limit of %d files." % (looked - limit, limit)
    return {"state": "done" if not broken else "stopped", "text": text, "files": rows, "findings": judge_files(rows) + _renamed(rows)}


def judge_files(rows):
    """Findings from the scan results: one for each different content on each computer."""
    out, groups = [], {}
    for r in rows:
        if r.get("verdict") in _BAD:
            groups.setdefault((r["host"], r["sha256"]), []).append(r)
    for (host, sha), same in sorted(groups.items()):
        r = same[0]
        paths = []
        for s in same:
            for p in [s["path"] or s["file"]] + s["also"]:
                if p not in paths:
                    paths.append(p)
        why = sorted({w for s in same for w in s["why"]})
        active = [w for w in why if w in ("running", "autostart")]
        level = _BAD[r["verdict"]]
        if level == "high" and active:
            level = "critical" if r["verdict"] == "Malicious" else "high"
        elif level == "low" and active and "autostart" in active and not r["signature"] == "Valid":
            level = "medium"
        name = paths[0].replace("\\", "/").rsplit("/", 1)[-1]
        state = {"running": "it was running", "autostart": "it starts by itself", "deleted": "it had been deleted", "new": "it came in recently", "in use": "a program still held it open", "ran earlier": "it ran earlier", "finding": "another finding names it"}
        title = "%s: %s%s" % ({"Malicious": "Malware", "Likely Malicious": "Very likely malware", "Suspicious": "Suspicious file"}[r["verdict"]], name,
                              " (%s)" % " and ".join(state[w] for w in active) if active else "")
        detail = "Path: %s. SHA-256: %s. %s, %s bytes. Why it was checked: %s. Scanner: %s, %s confidence. Reasons: %s." % (
            "; ".join(paths[:4]), sha, r.get("type") or "unknown kind", "{:,}".format(r["size"]), ", ".join(state.get(w, w) for w in why) or "it is in the evidence",
            r["verdict"], str(r.get("confidence") or "unknown").lower(), "; ".join(x["title"] for x in r.get("reasons") or []) or "see the scan")
        if r["signature"]:
            detail += " Signature: %s." % r["signature"]
        if r["source"]:
            detail += " Downloaded: %s." % r["source"]
        if r.get("addresses"):
            detail += " Addresses in the file: %s." % ", ".join(r["addresses"][:6])
        detail += " The file was not run. Copy in the evidence: %s." % r["file"]
        out.append({"id": "MALW-%s" % sha[:6].upper(), "host": host, "title": title, "severity": level, "detail": detail, "tech": (["T1204.002"] + [t for t in r.get("techniques") or [] if t != "T1204.002"])[:8],
                    "category": "persistence" if "autostart" in active else "execution", "time": r["time"], "time_kind": "file created", "records": []})
    order = ("low", "medium", "high", "critical")
    out.sort(key=lambda f: (-order.index(f["severity"]), f["host"], f["id"]))
    return out


STUDIES = "Hawk_Studies"
_RESULTS = {"harmful": "Harmful", "suspicious": "Suspicious", "nothing": "Nothing harmful found", "known": "Known software"}


def studies(root, malware=None):
    """Files that Hawk Malware Scan looked at in depth: results of the rules, opinions and the decision of a person."""
    base, out = os.path.join(root, STUDIES), []
    where = {}
    for f in (malware or {}).get("files") or []:
        where.setdefault(f.get("sha256"), []).append({"host": f.get("host") or "", "path": f.get("path") or f.get("file") or ""})
    for n in sorted(os.listdir(base)) if os.path.isdir(base) and not os.path.islink(base) else []:
        path = os.path.join(base, n, "study.json")
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        try:
            d = core._read_json(path)
            result, looks = d["result"], d["looks"]
            seen = looks["behaviour"].get("seen") or {}
            ruling = d.get("decision") or {}
            out.append({"folder": "%s/%s" % (STUDIES, n), "name": core._clean(d["name"], 160), "type": core._clean(d["type"], 120), "sha256": core._clean(d["sha256"], 64), "size": int(d["size"]),
                        "result": ruling.get("result") if ruling.get("result") in _RESULTS else result["result"], "by_rules": result["result"], "sure": core._clean(result["sure"], 20), "family": core._clean(result.get("family"), 80),
                        "reasons": [core._clean(r["title"], 200) for r in result["reasons"]][:10], "done": [k for k in ("scan", "reputation", "code", "behaviour") if looks[k]["state"] == "done"],
                        "missing": [core._clean(x, 300) for x in result["missing"]], "machine": core._clean(seen.get("machine"), 60),
                        "did": [{"title": core._clean(f["title"], 200), "detail": core._clean(f["detail"], 400), "tech": core.techniques_of([str((f.get("data") or {}).get("attack") or "")])} for f in looks["behaviour"].get("findings") or []
                                if str(f.get("severity")).lower() in ("medium", "high", "critical")][:15],
                        "asked": sorted({core._clean(x.get("name") or x.get("address"), 200) for k in ("names", "connections", "requests") for x in seen.get(k) or [] if x.get("name") or x.get("address")})[:20],
                        "opinions": [{"by": core._clean(o["by"], 60), "result": o["result"], "reasons": core._clean(o["reasons"], 2000)} for o in d.get("opinions") or [] if o.get("result") in _RESULTS],
                        "decision": {k: core._clean(ruling.get(k), 1000) for k in ("by", "at", "reason")} if ruling else {}, "where": where.get(d["sha256"], [])[:10]})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
    return out


def with_studies(findings, done):
    """The findings of the malware check, corrected by the studies. A study looks deeper than the quick scan, and a person's decision stands above both."""
    by, out = {s["sha256"]: s for s in done}, []
    have = set()
    for f in findings:
        m = re.search(r"SHA-256: ([0-9a-f]{64})", f["detail"]) if f["id"].startswith("MALW-") else None
        s = by.get(m.group(1)) if m else None
        if not s:
            out.append(f)
            continue
        have.add((f["host"], s["sha256"]))
        out.append(_studied(dict(f), s))
    for s in done:                                  # the quick scan saw nothing, the study did
        for w in s["where"]:
            if s["result"] in ("harmful", "suspicious") and (w["host"], s["sha256"]) not in have:
                have.add((w["host"], s["sha256"]))
                out.append(_studied({"id": "MALW-%s" % s["sha256"][:6].upper(), "host": w["host"], "title": "", "severity": "high", "detail": "Path: %s. SHA-256: %s." % (w["path"], s["sha256"]), "tech": ["T1204.002"],
                                     "category": "execution", "time": "", "time_kind": "", "records": []}, s))
    return out


def _studied(f, s):
    f["title"] = {"harmful": "Malware: %s", "suspicious": "Suspicious file: %s", "nothing": "Nothing harmful found in: %s", "known": "Known software: %s"}[s["result"]] % s["name"] + (" (%s)" % s["family"] if s["family"] and s["result"] == "harmful" else "")
    if s["result"] in ("nothing", "known"):
        f["severity"] = "info" if s["decision"] else "low"
    elif s["result"] == "harmful" and core.SEV.index(f["severity"]) < 3:
        f["severity"] = "high"
    f["detail"] = f["detail"].replace(" The file was not run.", "") + " Studied in depth (%s): %s%s." % (", ".join(s["done"]), _RESULTS[s["result"]], ", decided by %s" % s["decision"]["by"].rstrip(".") if s["decision"] else ", how sure: %s" % s["sure"])
    if s["did"]:
        f["detail"] += " In a sealed machine it did this: %s." % "; ".join(d["title"] for d in s["did"][:8])
    f["tech"] = list(dict.fromkeys(f["tech"] + [t for d in s["did"] for t in d["tech"]]))[:10]
    return f


def _write(path, doc):
    """Written in one step; characters that antivirus programs react to are escaped, as in the case summary."""
    text = re.sub(r"[(/'<>&|$;=]", lambda m: "\\u%04x" % ord(m.group()), json.dumps(doc))
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(path + ".tmp", path)


# ---- 2. one story from many findings ------------------------------------------------------------

_PLAIN = {"reconnaissance": "looked around from outside", "resource-development": "prepared tools", "initial-access": "got in", "execution": "ran code", "persistence": "made a way to come back",
          "privilege-escalation": "gained more rights", "stealth": "hid traces", "defense-evasion": "hid traces", "defense-impairment": "switched off protection", "credential-access": "went for passwords",
          "discovery": "looked around inside", "lateral-movement": "moved to another computer", "collection": "gathered data", "command-and-control": "talked to an outside computer", "exfiltration": "sent data out",
          "impact": "caused damage"}
_GOAL = {"credential-access", "lateral-movement", "exfiltration", "impact", "command-and-control", "persistence"}
_COMMON = {"powershell.exe", "pwsh.exe", "cmd.exe", "winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "svchost.exe", "services.exe",
           "explorer.exe", "lsass.exe", "wmic.exe", "net.exe", "net1.exe", "reg.exe", "schtasks.exe", "sc.exe", "conhost.exe", "taskhostw.exe", "127.0.0.1", "0.0.0.0", "msedge.exe", "chrome.exe", "firefox.exe"}
_HOUR = 3600


def _act(f):
    """What the attacker did here, in plain words. A file that was found is not a file that ran."""
    if "SDelete" in f["title"]:
        return "wiped files"
    return "left a harmful file" if f["id"].startswith("MALW-") else _PLAIN.get(f["tactic"], f["tactic"])


def _live(f):
    """A finding that counts: suspicious, no weak setting, not rejected by a person."""
    d = f.get("decision") or {}
    return f["suspicious"] and not f["posture"] and d.get("decision") != "false alarm" and not f["id"].startswith("CHAIN-")


def _seconds(f):
    t = core._stamp(f["time"]) if f["time"] and not f.get("time_kind") else ""
    try:
        return records._seconds(f["time"][:19].replace(" ", "T") + "Z") if t else None
    except (ValueError, IndexError, OverflowError):
        return None


_SOFT = ("process started", "file last changed", "file changed")


def _soft(f):
    """The time of a program start or of the last change of a file. It fits near an event, alone it proves no order."""
    return _seconds(dict(f, time_kind="")) if f.get("time_kind") in _SOFT else None


def _sum(f):
    """The finding that only says that many attack rules matched."""
    return f["id"].startswith("HAWK-LOG-")


_REMOTE = {"T1021", "T1569", "T1570"}
_LOCKED = re.compile(r"(?i)files?\b.* (renamed|encrypted|locked)\b")


def stories(cases):
    """Findings that belong together: the same file or address, or serious ones close together on one computer.
    A story needs three stages of an attack, two serious findings and a stage that matters."""
    rows = []
    for c in cases:
        if c["tool"] == "Hawk Malware Scan":
            continue
        for f in c["findings"]:
            if _live(f) and core._rank(f) >= 2 and f["tactic"]:
                rows.append({"host": c["host"], "f": f, "at": _seconds(f), "until": _seconds(dict(f, time=f.get("last") or f["time"])) or 0, "things": case.things(f) - _COMMON, "case": c})
    firm = {}
    for r in rows:
        if r["at"] is not None and core._rank(r["f"]) >= 3:
            firm.setdefault(r["host"].lower(), []).append(r["at"])
    for r in rows:
        t = _soft(r["f"]) if r["at"] is None else None
        if t is not None and any(abs(t - x) <= 12 * _HOUR for x in firm.get(r["host"].lower(), ())):
            r["at"] = r["until"] = t
    boss = list(range(len(rows)))

    def top(i):
        while boss[i] != i:
            boss[i] = boss[boss[i]]
            i = boss[i]
        return i

    def join(a, b):
        boss[top(a)] = top(b)
    # The same file or address. One that stands in very many findings says nothing about any of them.
    by_thing = {}
    for i, r in enumerate(rows):
        for t in r["things"]:
            by_thing.setdefault(t, []).append(i)
    for t, idx in by_thing.items():
        if len(idx) <= 40:
            for a, b in zip(idx, idx[1:]):
                x, y = rows[a]["at"], rows[b]["at"]
                if x is None or y is None or abs(x - y) <= 14 * 24 * _HOUR:
                    join(a, b)
    # Serious findings within half a day on one computer, and the same act seen twice: once in a log, once in a state without time
    by_host = {}
    for i, r in enumerate(rows):
        if r["at"] is not None and core._rank(r["f"]) >= 3:
            by_host.setdefault(r["host"].lower(), []).append(i)
    for idx in by_host.values():
        idx.sort(key=lambda i: rows[i]["at"])
        for a, b in zip(idx, idx[1:]):
            if rows[b]["at"] - rows[a]["at"] <= 12 * _HOUR:
                join(a, b)
    # A match of an attack rule counts one level lower than the rule says. Near a serious finding it is part of the same story.
    for i, r in enumerate(rows):
        if r["at"] is not None and r["f"]["id"].startswith("SIGMA-") and core._rank(r["f"]) == 2:
            near = [k for k in by_host.get(r["host"].lower(), ()) if abs(rows[k]["at"] - r["at"]) <= 12 * _HOUR]
            if near:
                join(i, min(near, key=lambda k: abs(rows[k]["at"] - r["at"])))
    # One computer works on another one: both show it in the same minutes
    far = [(i, r) for i, r in enumerate(rows) if r["at"] is not None and _REMOTE & {t.split(".")[0] for t in r["f"]["techniques"]}]
    for n, (i, a) in enumerate(far):
        for k, b in far[n + 1:]:
            if a["host"].lower() != b["host"].lower() and a["at"] <= b["until"] + 120 and b["at"] <= a["until"] + 120:
                join(i, k)
    acts = {}
    for i, r in enumerate(rows):
        if core._rank(r["f"]) >= 3:
            for t in r["f"]["techniques"]:
                acts.setdefault((r["host"].lower(), t), []).append(i)
    for idx in acts.values():
        for i in idx:
            if rows[i]["at"] is None or rows[idx[0]]["at"] is None:
                join(idx[0], i)
    groups = {}
    for i, r in enumerate(rows):
        groups.setdefault(top(i), []).append(r)
    out = []
    for g in groups.values():
        stages = {r["f"]["tactic"] for r in g}
        serious = [r for r in g if core._rank(r["f"]) >= 3]
        dated = sorted((r for r in g if r["at"] is not None), key=lambda r: (r["at"], core.TACTIC_ORDER.index(r["f"]["tactic"]) if r["f"]["tactic"] in core.TACTIC_ORDER else 99))
        if len(stages) < 3 or len(serious) < 2 or len(dated) < 2 or not stages & _GOAL:
            continue
        # One line for each stage on each computer: its first serious finding, or its first one.
        # A critical finding also gets a line when it shows another technique: locked files must not hide behind deleted backups.
        steps, seen, shown = [], set(), set()
        locked = {r["host"].lower() for r in dated if "T1486" in r["f"]["techniques"] and _LOCKED.search(r["f"]["title"])}
        single = [r for r in serious if not _sum(r["f"])]
        for r in dated:
            if _sum(r["f"]) and len(dated) > 3:
                continue                                     # a summary of other findings is no step of its own
            key = (r["f"]["tactic"], r["host"].lower())
            new = {(key[1], t.split(".")[0]) for t in r["f"]["techniques"]}
            if key in seen and "T1486" in r["f"]["techniques"] and key[1] in locked and not _LOCKED.search(r["f"]["title"]):
                continue                                     # the finding that counts the locked files says it better
            if key in seen and core._rank(r["f"]) == 4 and new and not new & shown:
                shown |= new
                steps.append(r)
                continue
            if key in seen or core._rank(r["f"]) < 3 and any(o["f"]["tactic"] == key[0] and o["host"].lower() == key[1] for o in single if o["at"] is not None):
                continue
            seen.add(key)
            shown |= new
            steps.append(r)
        undated = [r for r in g if r["at"] is None and (r["f"]["tactic"], r["host"].lower()) not in seen]
        hosts = []
        for r in dated + undated:
            if r["host"] not in hosts:
                hosts.append(r["host"])
        verdict = _verdict(g, stages, serious, hosts)
        out.append({"name": verdict["name"], "sure": verdict["sure"], "because": verdict["because"], "missing": verdict["missing"], "could_be": verdict["could_be"], "hosts": hosts, "start": dated[0]["f"]["time"][:19], "end": dated[-1]["f"]["time"][:19], "seconds": int(dated[-1]["at"] - dated[0]["at"]), "count": len(g), "stages": len(stages),
                    "level": "critical" if len(stages) >= 4 and (stages & {"impact", "exfiltration", "credential-access", "lateral-movement"}) and len(serious) >= 3 else "high",
                    "steps": [{"time": r["f"]["time"][:19] if r["at"] is not None else "", "host": r["host"], "stage": r["f"]["tactic"], "plain": _act(r["f"]), "id": r["f"]["id"], "title": r["f"]["title"],
                               "level": r["f"]["severity"]} for r in steps + undated[:6]],
                    "techniques": sorted({t for r in g for t in r["f"]["techniques"]})[:20], "ids": [r["f"]["id"] for r in g], "case": dated[0]["case"]})
    out.sort(key=lambda s: (-s["stages"], s["start"]))
    return out


def _verdict(g, stages, serious, hosts):
    """What this attack is called, how sure that is and why, what is not visible, and what else it could be."""
    techs = {t.split(".")[0] for r in g if not _sum(r["f"]) for t in r["f"]["techniques"]}
    lost = {t.split(".")[0] for r in serious if not _sum(r["f"]) for t in r["f"]["techniques"]}       # one overwritten file is no destroyed company
    opened = {t.split(".")[0] for r in g if not r["f"]["id"].startswith("MALW-") for t in r["f"]["techniques"]}      # a file that was found says nothing about how it came
    words = " ".join(r["f"]["title"] for r in g)
    ways = [w for w, yes in (("a harmful mail or document", opened & {"T1566", "T1204"} or re.search(r"(?i)winword|excel|outlook|office application|phishing", words)),
                             ("password guessing", "T1110" in techs), ("an attack on a web server", techs & {"T1190", "T1505"}), ("a remote access service", "T1133" in techs)) if yes]
    if techs & {"T1486"}:
        name, other = "Ransomware attack", "An encryption or backup program that the company runs itself."
    elif lost & {"T1485", "T1561", "T1490"}:
        name, other = "Attack that destroys data or backups", "Maintenance that removes old backups. Ask who has done it."
    elif "exfiltration" in stages:
        name, other = "Data theft", "A planned backup or a large file transfer. Ask the owner of the computer."
    elif techs & {"T1190", "T1505"}:
        name, other = "Break-in through a web server", "A security test. Ask whether one was ordered."
    elif len(hosts) > 1 and "lateral-movement" in stages:
        name, other = "Attack that spreads inside the network", "An administrator who works on many computers. Ask for the ticket."
    elif "credential-access" in stages and "initial-access" not in stages and not ways:
        name, other = "Theft of passwords", "A security test or a password tool of an administrator."
    elif "command-and-control" in stages:
        name, other = "Computer controlled from outside", "Remote support that the company uses itself."
    else:
        name, other = "Break-in", "Work of an administrator, or a security test. Ask for the ticket."
    if "exfiltration" in stages and name != "Data theft":
        name += " with data theft"
    elif "collection" in stages and techs & {"T1005", "T1119", "T1560"} and name not in ("Data theft", "Ransomware attack"):
        name += " and gathers files" if name.startswith("Attack") else " with files gathered"
    ways = [w for w in ways if not (w == "an attack on a web server" and name.startswith("Break-in through a web server"))]
    if ways:
        name += ", started by " + " and ".join(ways[:2])
    kinds = {r["f"]["source"] for r in serious}
    because = ["%d different stages of an attack are visible." % len(stages), "%d of the %d findings are serious." % (len(serious), len(g))]
    points = (len(stages) >= 4) + (len(serious) >= 3)
    if len(kinds) > 1:
        points += 1
        because.append("They come from %d different kinds of evidence." % len(kinds))
    names = {}
    for r in g:
        for t in r["things"]:
            names.setdefault(t, set()).add(r["host"].lower())
    both = sorted(t for t, h in names.items() if len(h) > 1)
    if both:
        points += 1
        because.append("The same address, file or account stands on more than one computer: %s." % ", ".join(both[:3]))
    missing = []
    if not ways and "initial-access" not in stages:
        missing.append("How the attacker got in is not visible.")
    none = sum(1 for r in g if r["at"] is None)
    if none:
        missing.append("%d of the findings have no time of their own, so their place in the order is open." % none)
    return {"name": name, "sure": "strong signs" if points >= 3 else "clear signs" if points == 2 else "some signs", "because": because, "missing": missing, "could_be": other}


def add_stories(cases):
    """Put each story as one finding on the computer where it starts. It waits for a person like every other finding."""
    for s in stories(cases):
        took = "%d minute(s)" % max(1, s["seconds"] // 60) if s["seconds"] < 2 * _HOUR else "%d hours" % (s["seconds"] // _HOUR) if s["seconds"] < 48 * _HOUR else "%d days" % (s["seconds"] // (24 * _HOUR))
        f = core._finding("CHAIN-" + hashlib.sha256("|".join(sorted(h.lower() for h in s["hosts"])).encode("utf-8", "replace")).hexdigest()[:6].upper(),
                          "%s on %s within %s" % (s["name"], " and ".join(s["hosts"][:3]) + (" and %d more" % (len(s["hosts"]) - 3) if len(s["hosts"]) > 3 else ""), took),
                          s["level"], True, "linked findings", "%s: %s " % (s["sure"].capitalize(), " ".join(s["because"])) + " ".join("%d) %s %s, %s (%s)." % (n + 1, x["time"][5:16].replace("T", " ") or "no time", x["host"], x["plain"], x["id"]) for n, x in enumerate(s["steps"][:12])) + (" And %d more step(s)." % (len(s["steps"]) - 12) if len(s["steps"]) > 12 else "") + (" Not visible: " + " ".join(s["missing"]) if s["missing"] else "") + " It could also be: " + s["could_be"],
                          [], "", "", ["Check the steps one by one. When one of them is a false alarm, reject it: the story is then made again without it."])
        f["story"] = {k: s[k] for k in ("name", "sure", "because", "missing", "could_be", "hosts", "start", "end", "count", "stages", "steps", "ids")}
        if not any(o["id"] == f["id"] for o in s["case"]["findings"]):
            s["case"]["findings"].append(f)
    return cases


# ---- 3. one score with its reasons ----------------------------------------------------------------

BANDS = ((70, "act now"), (45, "check today"), (20, "check this week"), (0, "nothing striking"))
_POINTS = {4: 28, 3: 16, 2: 6, 1: 1}
_SCAN = {"Malicious": (90, "The scanner calls the file malicious"), "Likely Malicious": (75, "The scanner calls the file very likely malicious"), "Suspicious": (45, "The scanner calls the file suspicious"),
         "Low Risk": (15, "The scanner found small oddities"), "Clean": (0, "The scanner found nothing")}


def score(c):
    """{"score": 0-100, "band": ..., "reasons": [[points, text], ...]} for one computer or file.
    It says what to look at first. It is no probability and no proof."""
    if c["tool"] == "Hawk Malware Scan":
        points, text = _SCAN.get(c.get("verdict"), (0, "No result"))
        why = [[points, text + "."]]
        if points >= 45 and str(c.get("confidence")).lower() == "low":
            why.append([-10, "The scanner is not sure (low confidence)."])
        for f in sorted((f for f in c["findings"] if core._rank(f) >= 3), key=lambda f: -core._rank(f))[:4]:
            why.append([0, "%s (%s)" % (f["title"], f["id"])])
        return _scored(why)
    why, live = [], [f for f in c["findings"] if _live(f)]
    stages = {}
    for f in live:
        key = f["tactic"] or "other"
        if key not in stages or core._rank(f) > core._rank(stages[key]):
            stages[key] = f
    ordered = sorted(stages.items(), key=lambda x: (-core._rank(x[1]), core.TACTIC_ORDER.index(x[0]) if x[0] in core.TACTIC_ORDER else 99))
    # The worst finding of each stage counts once. Ten equal ones are no more proof than one.
    for n, (stage, f) in enumerate(ordered):
        same = sum(1 for o in live if (o["tactic"] or "other") == stage)
        if core._rank(f) == 0:
            continue
        points = _POINTS[core._rank(f)] if n < 6 else _POINTS[core._rank(f)] // 2
        why.append([points, "%s: %s (%s)%s" % (core.TACTICS[stage]["label"] if stage in core.TACTICS else "Other", f["title"], f["id"], ", and %d more of this stage" % (same - 1) if same > 1 else "")])
    serious = [f for f in live if core._rank(f) >= 3]
    if any(f["id"].startswith("CHAIN-") and (f.get("decision") or {}).get("decision") != "false alarm" for f in c["findings"]):
        why.append([20, "Several findings belong together and follow each other in time."])
    if any(f["id"].startswith("MALW-") and core._rank(f) >= 3 for f in live):
        why.append([15, "A harmful program is among the files of this computer."])
    if len({f["source"] for f in serious}) >= 2:
        why.append([8, "Serious findings come from different kinds of evidence."])
    total = sum(p for p, _ in why)
    if not serious and total > 40:
        why.append([40 - total, "No single finding is serious, so the score stops at 40."])
    elif len(serious) == 1 and total > 60:
        why.append([60 - total, "Only one finding is serious, so the score stops at 60."])
    # A person's decision counts more than any rule.
    sure = [f for f in live if (f.get("decision") or {}).get("decision") == "confirmed"]
    total = sum(p for p, _ in why)
    worst = max([core._rank(f) for f in sure] or [0])
    floor = {4: 90, 3: 75, 2: 45}.get(worst, 0)
    if floor > total:
        by = next(f for f in sure if core._rank(f) == worst)
        why.append([floor - total, "%s confirmed %s." % ((by.get("decision") or {}).get("by") or "An analyst", by["id"])])
    no = sum(1 for f in c["findings"] if (f.get("decision") or {}).get("decision") == "false alarm")
    if no:
        why.append([0, "%d finding(s) that a person rejected do not count." % no])
    return _scored(why or [[0, "No finding asks for attention. That does not prove the computer is clean."]])


def rated(cases):
    """What gets a score. A memory image counts by itself when it holds something, or when nothing else came from that computer."""
    hosts = {c["host"].lower() for c in cases if c["tool"] != core.MEMORY}
    return [c for c in cases if c["tool"] != core.MEMORY or c["host"].lower() not in hosts or any(core._rank(f) >= 2 for f in c["findings"])]


def label(c, cases):
    """The name of a computer, with the day when the case holds more than one collection of it."""
    same = [o for o in cases if o["host"].lower() == c["host"].lower() and o["tool"] == c["tool"]]
    if c["tool"] == core.MEMORY:
        return "%s (memory)" % c["host"]
    return "%s (collected %s)" % (c["host"], c["collected_at"][:16].replace("T", " ") or "at an unknown time") if len(same) > 1 else c["host"]


def _scored(why):
    total = max(0, min(100, sum(p for p, _ in why)))
    return {"score": total, "band": next(t for low, t in BANDS if total >= low), "reasons": why}


# ---- 4. step-by-step guides -------------------------------------------------------------------------

ANSWERS = {"yes": "Yes, found", "no": "No sign", "unclear": "Cannot be said"}
_guides = {}


def guides():
    if not _guides:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hawk_guides.json"), encoding="utf-8") as fh:
            _guides.update((g["id"], g) for g in json.load(fh)["guides"])
    return _guides


def _pick(gid):
    g = guides().get(str(gid))
    if not g:
        raise core.HawkError("There is no guide %s. Choose one of: %s." % (core._clean(gid, 40), ", ".join(guides())))
    return g


def answers(root):
    path = os.path.join(root, core.NOTES_FOLDER, "guides.json")
    if not os.path.isfile(path) or os.path.islink(path):
        return {}
    try:
        doc = core._read_json(path)
        return {str(k): v for k, v in doc["answers"].items() if isinstance(v, dict)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise core.HawkError("The answers of the guides cannot be read (%s): %s" % (core._clean(exc, 120), path))


def answer_step(root, gid, step, value, note, by):
    """Save a person's answer to one step. An empty value removes it."""
    g, by, step = _pick(gid), core._clean(by, 80).strip(), int(step)
    if not by:
        raise core.HawkError("An answer needs the name of the person who gives it.")
    if not 1 <= step <= len(g["steps"]):
        raise core.HawkError("The guide has steps 1 to %d." % len(g["steps"]))
    if value and value not in ANSWERS:
        raise core.HawkError("The answer is one of: %s." % ", ".join(ANSWERS))
    folder = os.path.join(root, core.NOTES_FOLDER)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "guides.json")
    with case._Lock(path):
        doc, key = answers(root), "%s.%d" % (gid, step)
        doc.pop(key, None)
        if value:
            doc[key] = {"answer": value, "note": core._clean(note, 1000), "by": by, "at": case._now()}
        case._save(path, {"hawk_guides": 1, "answers": doc})


def work_through(root, gid, cases=None):
    """One guide with what this case holds for each step: findings, records and whether it can be answered at all."""
    g = _pick(gid)
    db = case.store(root)
    cases = case.whole(root)[0] if cases is None else cases
    kinds = {k["kind"] for k in db.kinds()}
    looks = [[w.lower() for w in s["search"]] for s in g["steps"]]
    hits, first = [{} for _ in looks], [[] for _ in looks]
    needs = [set(s["needs"]) for s in g["steps"]]
    for rid, host, when, kind, text in db.each():           # one pass for all steps
        low = None
        for i, words in enumerate(looks):
            if kind not in needs[i] and kind not in ("collected", "text file", "mail"):
                continue                                     # not the long lists of file times: every word is in there
            low = low or text.lower()
            any_word = False
            for w in words:
                # A number such as 5001 is an event number, not a part of a longer one.
                if w in low and (not w.isdigit() or re.search(r"(?<![\w.:-])%s(?![\w.:-]*\d)" % w, low)):
                    hits[i][w] = hits[i].get(w, 0) + 1
                    any_word = True
            if any_word and len(first[i]) < 400:
                first[i].append((when or "9", rid))
    own, out = answers(root), []
    for i, s in enumerate(g["steps"]):
        found = []
        for c in cases:
            for f in c["findings"]:
                if _live(f) and core._rank(f) >= 2 and (f["tactic"] in s["tactics"] or {t.split(".")[0] for t in f["techniques"]} & set(s["techniques"])):
                    found.append({"host": c["host"], "id": f["id"], "title": f["title"], "level": f["severity"], "time": f["time"][:19], "decision": (f.get("decision") or {}).get("decision", ""),
                                  "close": bool({t.split(".")[0] for t in f["techniques"]} & set(s["techniques"]))})
        found.sort(key=lambda f: (not f["close"], -core.SEV.index(f["level"]), f["time"] or "9"))
        can = bool(needs[i] & kinds) or bool(found)
        rows = db.get([rid for _, rid in sorted(first[i])[:3]]) if first[i] else []
        out.append({"step": i + 1, "question": s["question"], "normal": s["normal"], "bad": s["bad"], "next": s["next"], "findings": found[:6], "more_findings": max(0, len(found) - 6),
                    "searches": [{"words": w, "records": hits[i].get(w.lower(), 0)} for w in s["search"]], "first_records": rows, "can_be_answered": can,
                    "state": "look at the findings" if found else "look at the records" if hits[i] else "nothing found" if can else "not possible: the case holds no %s" % " or ".join(sorted(needs[i])),
                    "answer": own.get("%s.%d" % (gid, i + 1))})
    return {"id": gid, "name": g["name"], "when": g["when"], "steps": out, "answered": sum(1 for s in out if s["answer"])}


def suggest_guide(cases):
    """The guide that fits the findings best, or ""."""
    have = {}
    for c in cases:
        for f in c["findings"]:
            if _live(f) and core._rank(f) >= 3:
                for t in f["techniques"]:
                    have[t.split(".")[0]] = max(have.get(t.split(".")[0], 0), core._rank(f))
    if "T1486" in have or "T1490" in have:
        return "ransomware"
    for gid, techs in (("web-server", ("T1190", "T1505")), ("phishing", ("T1566",)), ("data-theft", ("T1567", "T1048", "T1052")), ("stolen-account", ("T1110",)), ("malware", ("T1204",)), ("stolen-account", ("T1078",))):
        if any(t in have for t in techs):
            return gid
    return "malware" if have else ""


# ---- 5. what has to be done, by whom, until when ----------------------------------------------------

STATES = {"open": "Open", "doing": "In work", "done": "Done"}


def actions(root):
    path = os.path.join(root, core.NOTES_FOLDER, "actions.json")
    if not os.path.isfile(path) or os.path.islink(path):
        return []
    try:
        return [a for a in core._read_json(path)["actions"] if isinstance(a, dict) and a.get("id") and a.get("what")]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise core.HawkError("The action list cannot be read (%s): %s" % (core._clean(exc, 120), path))


def save_action(root, by, aid="", what="", who="", until="", state="open", source="", remove=False):
    """Add or change one action. Every change keeps who made it and when."""
    by = core._clean(by, 80).strip()
    if not by:
        raise core.HawkError("A change of the action list needs your name.")
    until = str(until or "").strip()
    if until and not re.match(r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$", until):
        raise core.HawkError("Write the date as 2027-01-31.")
    if state not in STATES:
        raise core.HawkError("The state is one of: %s." % ", ".join(STATES))
    what = core._clean(what, 500).strip()
    folder = os.path.join(root, core.NOTES_FOLDER)
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "actions.json")
    with case._Lock(path):
        rows = actions(root)
        old = next((a for a in rows if a["id"] == aid), None)
        if aid and not old:
            raise core.HawkError("There is no action %s." % core._clean(aid, 20))
        if remove:
            rows.remove(old)
        else:
            if not what:
                raise core.HawkError("Write what has to be done.")
            new = {"what": what, "who": core._clean(who, 120).strip(), "until": until, "state": state, "source": core._clean(source, 200), "by": by, "at": case._now()}
            if old:
                old.update(new, source=old.get("source") or new["source"])
            else:
                number = max([int(a["id"][1:]) for a in rows if re.match(r"^A\d+$", str(a["id"]))] or [0]) + 1
                if len(rows) >= 300:
                    raise core.HawkError("The list is full (300 actions).")
                aid = "A%d" % number
                rows.append(dict(new, id=aid))
        case._save(path, {"hawk_actions": 1, "actions": rows})
    return aid


def proposed_actions(root, cases):
    """Steps that the findings ask for and that are not on the list yet."""
    have = {re.sub(r"\W+", " ", a["what"].lower()).strip() for a in actions(root)}
    out = []
    for c in sorted(rated(cases), key=lambda c: -score(c)["score"]):
        a = core.analyse(c)
        if a["level"] not in ("medium", "high", "critical"):
            continue
        for when, text in zip(a["plan"], a["next_steps"]):
            text = text if text.startswith("Check ") else "%s: %s" % (c["host"], text)
            key = re.sub(r"\W+", " ", text.lower()).strip()
            if key not in have and when != "Later":
                have.add(key)
                out.append({"what": text, "when": when, "host": c["host"]})
    return out[:40]
