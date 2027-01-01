"""Which programs of a computer to look at first. Every program gets a number from 0 to 100, and every point has a reason.

Looked at are: where the program file is, its name, its signature, who started it, what the command says, which other
computers it talked to, and every finding that names this program. The number is no probability. It only says in which
order to look. A program without points is not proven to be good.

hawk_core loads this file and sets `core`. Standard library only, Python 3.6 or newer.
"""
import ipaddress
import re

core = None                             # hawk_core
HIGH, MEDIUM, LOW = 50, 25, 10

# Programs of Windows that always run from the same place.
_HOME = {n: r"\windows\system32" for n in ("svchost.exe", "lsass.exe", "lsaiso.exe", "services.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "smss.exe", "spoolsv.exe",
                                            "taskhostw.exe", "runtimebroker.exe", "sihost.exe", "dwm.exe", "fontdrvhost.exe", "conhost.exe", "dllhost.exe", "ctfmon.exe", "userinit.exe")}
_HOME["explorer.exe"] = r"\windows"
_ALONE = {"lsass.exe", "services.exe", "wininit.exe", "lsaiso.exe"}
_LOOKS = str.maketrans("0135$|", "olessl")
_WEB = re.compile(r"(?i)^(w3wp|httpd|apache2?|nginx|php-fpm[\d.]*|php-cgi|tomcat\d*|sqlservr|lighttpd|node)(\.exe)?$")
_SHELL = re.compile(r"(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|sh|bash|dash|zsh|ksh|python[\d.]*|perl|nc|ncat|socat)(\.exe)?$")
_HELPER = re.compile(r"(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|regasm|installutil|msbuild|certutil|bitsadmin|notepad|calc|wordpad|sh|bash|dash|python[\d.]*|perl|java|node|sudo|systemd|sshd)(\.exe)?$")
_SYSTEM = re.compile(r"(?i)^(.*\\)?(system|local ?system|s-1-5-18|nt authority\\system|nt-autorit.t\\system)$")
_OFFICE = re.compile(r"(?i)^(winword|excel|powerpnt|outlook|onenote|msaccess|mspub|acrobat|acrord32)\.exe$")
_BAD_SIGN = {"hashmismatch": "the file was changed after it was signed", "nottrusted": "the signature is not trusted", "revoked": "the certificate was called back"}
_POINTS = {"critical": 50, "high": 35, "medium": 15}
_OWN = ("MEM-PARENT", "MEM-PLACE", "MEM-DOC", "MEM-CMD")           # rate() looks at these itself
_DEEP = ("MEM-HIDDEN", "MEM-INJECT", "MEM-GHOST", "MEM-MASK")      # hardly ever by chance


def _outside(ip):
    try:
        return ipaddress.ip_address(str(ip).strip("[]").split("%")[0]).is_global
    except ValueError:
        return False


def _near(a, b):
    """True when one letter was changed, added, left out, or two neighbours were swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:] or a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]


def _full(name, path, windows):
    """Windows lists running programs without .exe: svchost. The file name decides, when it is there."""
    name = re.split(r"[\\/]", path)[-1].lower() if windows and path else name.lower()
    return name + ".exe" if windows and name and "." not in name else name


def like(name):
    """The Windows program that this name imitates, or nothing."""
    low = name.lower()
    if low in _HOME or len(low) < 9 or not low.endswith(".exe"):
        return ""
    flat = low[:-4].translate(_LOOKS).replace("rn", "m").replace("vv", "w")
    return next((n for n in _HOME if len(n) > 8 and (flat == n[:-4] or _near(low[:-4], n[:-4]))), "")


def _places(findings):
    """Findings that can name a program, with their text in small letters."""
    out = []
    for f in findings or []:
        if f.get("suspicious") and not f.get("posture") and f["severity"] in _POINTS and not f["id"].startswith(("CHAIN-", "NET-", "GUESS-", "HAWK-LOG-") + _OWN):
            text = (f["title"] + " | " + f["detail"]).lower().replace("\\\\", "\\")
            out.append((f, text, {int(n) for n in re.findall(r"\bpid\W{0,3}(\d{1,9})\b", text)}))
    return out


def _named(p, place):
    """True when the finding is about this program and not about any program with the same name."""
    f, text, numbers = place
    path, name = p["path"].lower(), p["name"].lower()
    if p["sha"] and p["sha"].lower() in text:
        return not _HELPER.match(name)
    if numbers:
        return p["pid"] in numbers and name in text
    command = p["command"].lower()
    if _HELPER.match(name) or name in _HOME or name + ".exe" in _HOME:                       # many run at the same time: only the same command counts
        rest = command.replace('"', "").partition(" ")[2].strip()
        return len(rest) > 12 and rest[:150] in text.replace('"', "")
    return len(path) > 6 and bool(re.search(r"[\\/]", path)) and bool(re.search(re.escape(path) + r"(?![\w.\-\\/])", text))


def rate(rows, sockets=(), findings=(), indicators=(), good=()):
    """`rows`: programs of one list as hawk_work.tree gives them, `up` being the row number of the one that started it.
    `sockets`: their connections, `of` being the row number. `good`: SHA-256 values known to be good.
    Returns one {"points", "level", "why"} for each row; `why` is a list of [points, reason, finding or ""]."""
    rules = core.KNOW["memory"]
    odd, document, shell = (re.compile(rules[k], re.I) for k in ("odd_place", "documents", "shells"))
    commands = [(title, sev, re.compile(rx, re.I)) for title, sev, _, rx in rules["commands"]]
    places, wires, wanted = _places(findings), {}, {(x["type"], x["value"]) for x in indicators or []}
    for s in sockets:
        wires.setdefault(s["of"], []).append(s)
    windows = sum("\\" in p["path"] or p["name"].lower().endswith(".exe") for p in rows) > sum(p["path"][:1] == "/" for p in rows)
    names, many = [_full(p["name"], p["path"], windows) for p in rows], {}
    for n in names:
        many[n] = many.get(n, 0) + 1
    # A finding that names very many programs says nothing about a single one.
    about, count = {}, {}
    for i, p in enumerate(rows):
        about[i] = [pl for pl in places if _named(p, pl)]
        for pl in about[i]:
            count[pl[0]["id"]] = count.get(pl[0]["id"], 0) + 1
    out = []
    for i, p in enumerate(rows):
        why, name, path = [], names[i], re.sub(r"^\\systemroot(?=\\)", r"c:\\windows", p["path"].lower().replace("/", "\\")) if "\\" in p["path"] else p["path"].lower()
        add = lambda points, text, finding="": why.append([points, text, finding])
        home, sign = _HOME.get(name), (p["signed"] or "").lower().replace(" ", "")
        trusted = bool(p["sha"]) and p["sha"].lower() in good
        up = names[p["up"]] if p.get("up") is not None else _full(p["parent_name"] or "", "", windows)
        command = p["command"] or ""
        real = path or (command.strip().strip('"').split('"')[0] if command.startswith('"') else command.split(" ")[0]).lower()

        if home and "\\" in path and not re.search(re.escape(home) + r"(\\|$)", path.rpartition("\\")[0] + "\\") and "\\winsxs\\" not in path and (name in _ALONE or "\\windows\\syswow64" != path.rpartition("\\")[0][-17:]):
            add(50, "It has the name of a Windows program, but runs from another place: %s" % p["path"])
        elif like(name):
            add(40, "Its name looks like %s" % like(name))
        want = rules["parents"].get(name)
        if want and up and up not in want and "\\" in (path or "\\"):
            add(35, "It was started by %s. Normal is %s" % (up, " or ".join(want)))
        if name in _ALONE and many[name] > 1 and p["seen"] != "started" and p.get("up") is not None and not (want and up.lower() in want):
            add(30, "More than one %s runs. Normal is one" % p["name"])
        if name in _ALONE and p["user"] and not _SYSTEM.match(p["user"].strip()) and re.search(r"[a-z]", p["user"], re.I):
            add(30, "It runs as %s. Normal is the system itself" % p["user"])
        if up and _OFFICE.match(up) and (shell.match(name) or _SHELL.match(name)):
            add(45, "The document program %s started it" % up)
        elif up and _WEB.match(up) and _SHELL.match(name) and not (up.lower().startswith("node") or _WEB.match(name)):
            add(30, "The server program %s started it" % up)
        if not trusted:
            place = odd.search(real)
            if place:
                add(5 if sign == "valid" else 20, "It runs from a place for temporary or shared files: %s" % (p["path"] or real))
            if re.search(r"^/(tmp|var/tmp|dev/shm)/(.*/)?\.[^/]", real):
                add(15, "Its file or folder is hidden")
            if sign in _BAD_SIGN:
                add(40, "Signature: %s" % _BAD_SIGN[sign])
            elif sign == "notsigned":
                add(10 if place else 5, "Its file has no signature")
        for title, sev, rx in commands:
            if rx.search(command[:4000]) and "davclnt.dll,davsetcookie" not in command.lower():     # Windows opens a web folder
                add(_POINTS[sev], "Its command: %s" % title)
        far = sorted({s["dst"] for s in wires.get(i, []) if _outside(s["dst"])})
        if far and re.match(rules["quiet"], name, re.I):
            add(25, "It talked to the internet, which is unusual for this program: %s" % ", ".join(far[:3]))
        elif far and not trusted and odd.search(real) and sign != "valid":
            add(20, "It runs from an unusual place and talked to the internet: %s" % ", ".join(far[:3]))
        if wanted:
            if p["sha"] and ("hash", p["sha"].lower()) in wanted:
                add(60, "The hash of its file is on your list")
            elif ("file", name) in wanted:
                add(20, "Its file name is on your list")
            hit = sorted({s["dst"] for s in wires.get(i, []) if ("ip", str(s["dst"]).lower()) in wanted})
            if hit:
                add(50, "It talked to an address on your list: %s" % ", ".join(hit[:3]))
        named = sorted((pl[0] for pl in about[i] if count[pl[0]["id"]] <= 12), key=lambda f: (-_POINTS[f["severity"]], f["id"]))
        titles, by_document = set(), any("document program" in w[1] for w in why)
        for f in named:
            if by_document and " spawned " in f["title"]:           # the same fact
                continue
            if f["title"] not in titles and len(titles) < 4:
                add(5 if titles else 50 if f["id"].startswith(_DEEP) and f["severity"] == "high" else _POINTS[f["severity"]], f["title"], f["id"])
                titles.add(f["title"])
        points = min(100, sum(w[0] for w in why))
        why.sort(key=lambda w: -w[0])
        out.append({"points": points, "level": "high" if points >= HIGH else "medium" if points >= MEDIUM else "low" if points >= LOW else "", "why": why})
    return out


def ranked(rows):
    """Row numbers with points, the highest first. Two logs often record the same start: it is named once."""
    out, seen = [], set()
    for i in sorted((i for i, p in enumerate(rows) if p["risk"]["points"]), key=lambda i: (-rows[i]["risk"]["points"], rows[i]["started"] or "", i)):
        p = rows[i]
        same = (p["pid"], p["name"].lower(), p["command"], (p["started"] or "")[:16])
        if same not in seen:
            seen.add(same)
            out.append(i)
    return out
