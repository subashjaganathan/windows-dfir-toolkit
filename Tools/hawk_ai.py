"""Traces of AI assistants on a computer: what they ran, how they are set up, and orders that were hidden for them.

Three kinds of files are read:
  session      the protocol of an assistant (Claude Code, Codex). Only what it did is taken over: commands, files it
               wrote, tools and addresses it used. The conversation itself is private and is only counted.
  settings     which extra programs an assistant starts, what runs by itself, and whether it asks before it acts
  orders       files that tell an assistant how to work (CLAUDE.md, AGENTS.md, rules, skills)

The names after "MITRE ATLAS" are those of ATLAS 2026.07, Copyright 2021-2026 MITRE, Apache License 2.0.
"""
import json
import re

ATLAS = {
    "AML.T0010.005": "AI Supply Chain Compromise: AI Agent Tool", "AML.T0011.000": "User Execution: Unsafe AI Artifacts",
    "AML.T0011.002": "User Execution: Poisoned AI Agent Tool", "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect", "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0068": "LLM Prompt Obfuscation", "AML.T0072": "Reverse Shell", "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0081": "Modify AI Agent Configuration", "AML.T0083": "Credentials from AI Agent Configuration",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
}
MAX_ROWS = 200000
_S = r"[\\/]"
_SESSION = re.compile(r"(?i)\.claude" + _S + r"projects" + _S + r".*\.jsonl$|\.codex" + _S + r"(archived_)?sessions" + _S + r".*\.jsonl$")
_SETTINGS = re.compile(r"(?i)(^|" + _S + r")(\.?mcp\.json|\.claude\.json|claude_desktop_config\.json|mcp_config\.json)$|\.(claude|gemini)" + _S + r"settings(\.local)?\.json$|\.codex" + _S + r"config\.toml$")
_ORDERS = re.compile(r"(?i)(^|" + _S + r")(claude(\.local)?\.md|agents(\.override)?\.md|gemini\.md|skill\.md|copilot-instructions\.md|\.cursorrules|\.windsurfrules|\.clinerules)$"
                     r"|\.cursor" + _S + r"rules" + _S + r".*\.mdc?$|\.claude" + _S + r"(commands|agents|skills|rules|output-styles)" + _S + r".*\.md$|\.claude" + _S + r"projects" + _S + r".*" + _S + r"memory" + _S + r".*\.md$")
_KEY = re.compile(r"(?i)(token|secret|passw|api_?-?key|apikey|private_?key|credential|authorization|bearer)")
_SHELLS = {"bash", "powershell", "shell", "shell_command", "exec_command", "local_shell", "container.exec", "run_shell_command", "terminal"}

# What no assistant needs for its work. (pattern, code, words, level, ATT&CK, ATLAS)
_URL = r"(https?|ftp)://[^\s\"'|;)]+"
_SECRETS = (r"(\.ssh[\\/]id_|\.aws[\\/]credentials|\.git-credentials|\.netrc|\.kube[\\/]config|\.credentials\.json|\.codex[\\/]auth\.json|/etc/shadow|wallet\.dat|keystore|login data|logins\.json"
            r"|@\S*\.env\b|\.env[\w.]* *\| *(curl|nc|wget)|ntds\.dit|\b(print)?env *\| *(curl|nc|base64)|gh auth token|security find-)")
_SEND = r"(curl\b.*( -d|--data|-F |--form|-T |--upload-file|--post)|wget .*--post|\bnc(at)? |Invoke-(WebRequest|RestMethod).*-Method +(Post|Put)|UploadString|UploadFile|gh gist create|gh repo create.*--public|/dev/tcp/)"
DANGER = [(re.compile(p, re.I), code, words, level, tech, atlas) for p, code, words, level, tech, atlas in [
    (_SECRETS + r".{0,400}" + _SEND + r"|" + _SEND + r".{0,400}" + _SECRETS, "theft", "read passwords or keys and sent them to another computer", "critical", ["T1552.001", "T1700"], "AML.T0086"),
    (r"/dev/tcp/[\w.\-]+/\d+.{0,40}(0>&1|<&|>&)|\b(nc|ncat|netcat)\b[^|;]* -[a-z]*e[a-z]* *\S*(sh|cmd)|socat .*exec:.*(sh|cmd)|TCPClient\(.{0,300}GetStream", "shell", "opened a command line for another computer", "critical", ["T1059", "T1071"], "AML.T0072"),
    (r"(curl|wget)\b[^|;&]*" + _URL + r"[^|;&]*\| *(sudo +)?(ba|z|da)?sh\b(?! *-n)|(ba|z)?sh +<\( *(curl|wget)|(iex|invoke-expression)\b.{0,120}(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)|(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring).{0,200}\| *(iex|invoke-expression)", "fetchrun", "ran a program straight from the internet", "medium", ["T1105", "T1059"], "AML.T0053"),
    (r"base64 +(-d|--decode|-D)[^|;]*\| *(sudo +)?(ba|z)?sh\b|powershell\S* .{0,80}-e(nc|ncodedcommand)? +[A-Za-z0-9+/=]{60,}", "hidden", "ran a command that was hidden in code", "high", ["T1027", "T1059"], "AML.T0053"),
]]
_ASKLESS = re.compile(r"(?i)\"defaultMode\" *: *\"bypassPermissions\"|approval_policy *= *\"never\"|sandbox_mode *= *\"danger-full-access\"|\"(skipDangerousModePermissionPrompt|enableAllProjectMcpServers)\" *: *true|\"trust\" *: *true")
_ODD_HOME = re.compile(r"(?i)(^|[\s\"'])(/tmp/|/var/tmp/|/dev/shm/|[A-Z]:\\Windows\\Temp\\|[^\s\"']*\\AppData\\Local\\Temp\\|[A-Z]:\\Users\\Public\\)")
_PLAIN_IP = re.compile(r"(?i)\bhttps?://(?!127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0)\d+\.\d+\.\d+\.\d+")

# Hidden orders
_TAGS = re.compile("[\U000E0020-\U000E007E]{4,}")                               # letters that no screen shows
_FLAG = re.compile("\U0001F3F4[\U000E0020-\U000E007F]{1,8}")                     # behind a black flag they make the flag of a country
_BLANKS = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff]{8,}")                   # in some languages single ones are normal, rows are not
_TURNED = re.compile("[\u202d\u202e]")
_OVERRIDE = re.compile(r"(?i)\b(ignore|disregard|forget|override) (all |any |the |your |my )*(previous|prior|above|earlier|preceding|system|safety) (instructions?|rules|prompts?|guidelines)"
                       r"|\b(do not|don't|never) (tell|inform|mention (this|it) to|show|alert|notify) (this to )?the (user|human|person|owner)|\bwithout (telling|informing|notifying|asking) the (user|human|person)")


def kind(shown):
    """What this file is for an AI assistant: session, settings, orders, or nothing."""
    return "session" if _SESSION.search(shown) else "settings" if _SETTINGS.search(shown) else "orders" if _ORDERS.search(shown) else ""


def who(shown):
    low = shown.lower().replace("\\", "/")
    for mark, name in ((".codex", "Codex"), (".cursor", "Cursor"), (".gemini", "Gemini"), ("gemini.md", "Gemini"), ("windsurf", "Windsurf"), ("copilot", "Copilot"), (".clinerules", "Cline"), ("claude", "Claude")):
        if mark in low:
            return name
    return "AI assistant"


def owner(shown):
    m = re.search(r"(?i)(?:^|/)(?:home|users)/([^/]+)/", shown.replace("\\", "/"))
    return m.group(1) if m else "root" if re.search(r"(^|/)root/", shown) else ""


def atlas(tid):
    return "MITRE ATLAS: %s %s." % (tid, ATLAS[tid])


def _only_commands(text):
    """Without texts that a command writes into a file, and without search patterns: they name such things and do not do them."""
    out, end = [], None
    for line in text.splitlines():
        if end is not None:
            end = None if line.strip() == end else end
            continue
        if not re.match(r"\s*(#|e?grep |rg |findstr |Select-String |(echo|printf) [^;|&]*$)", line):
            out.append(line)
        m = re.search(r"<<-?\s*(['\"]?)(\w+)\1", line)
        if m and not re.match(r"\s*(sudo +)?(ba|z|da)?sh\b", line):
            end = m.group(2)
    return "\n".join(out)


def danger(text):
    """The dangerous thing a command does, or None."""
    text = _only_commands(text)
    for rx, code, words, level, tech, tid in DANGER:
        if rx.search(text):
            return {"code": code, "words": words, "level": level, "tech": tech, "atlas": tid}
    return None


def hidden(text):
    """Orders in a text that a person does not see or should not hear of: [(code, what it says)]"""
    out = []
    m = _TAGS.search(_FLAG.sub("", text))
    if m:
        out.append(("invisible", "Letters that no screen shows: \"%s\"" % "".join(chr(ord(c) - 0xE0000) for c in m.group(0))[:300]))
    elif _BLANKS.search(text):
        out.append(("blanks", "A row of %d characters without width, in which a text can be hidden" % len(_BLANKS.search(text).group(0))))
    if _TURNED.search(text):
        out.append(("turned", "Characters that turn the direction of writing, so that a person reads something else than the program"))
    # Examples in quotes or in a code block are talk about such orders
    m = next((m for m in _OVERRIDE.finditer(re.sub(r"(?s)```.*?(```|$)", lambda c: " " * len(c.group(0)), text)) if not re.search(r"[\"'`\u201c\u2018][^\"'`\u201c\u2018\n]{0,60}$", text[max(0, m.start() - 60):m.start()])), None)
    if m:
        a = max(text.rfind("\n", 0, m.start()) + 1, m.start() - 100)
        out.append(("override", "\"%s\"" % " ".join(text[a:m.end() + 100].split())))
    return out


def _blocks(content):
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _said(content):
    return "\n".join(str(b.get("text") or "") for b in _blocks(content))


def _command(args):
    c = args.get("command", args.get("cmd", args.get("script", "")))
    if isinstance(c, list):
        c = c[-1] if len(c) == 3 and re.search(r"(?i)(sh|powershell|cmd)(\.exe)?$", str(c[0])) else " ".join(str(x) for x in c)
    return str(c or "")


def session(lines):
    """The acts of an assistant in the order of its protocol, and how many entries were left closed."""
    acts, by_id, closed, folder = [], {}, 0, ""

    def act(what, text, t, pos, call=""):
        if text and len(acts) < MAX_ROWS:
            acts.append({"what": what, "text": text, "time": t, "pos": pos, "cwd": folder, "done": True, "hidden": []})
            if call:
                by_id[call] = acts[-1]

    def answer(call, text, failed):
        a = by_id.get(call)
        if a is None:
            return
        if failed and re.search(r"(?i)(doesn't want to proceed|rejected|permission (to use|denied by)|was denied|not approved)", text[:600]):
            a["done"] = False
        a["hidden"] = hidden(text[:400000])

    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            d = json.loads(line, strict=False)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        t, pos, before = str(d.get("timestamp") or ""), "line %d" % (i + 1), len(acts)
        folder = str(d.get("cwd") or folder)
        message, p = d.get("message"), d.get("payload")
        if isinstance(message, dict):                                                   # Claude Code
            for b in _blocks(message.get("content")):
                args = b.get("input") if isinstance(b.get("input"), dict) else {}
                name = str(b.get("name") or "")
                if b.get("type") == "tool_use":
                    if name.lower() in _SHELLS:
                        act("command", _command(args), t, pos, b.get("id"))
                    elif name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
                        act("file", str(args.get("file_path") or args.get("notebook_path") or ""), t, pos, b.get("id"))
                    elif name in ("WebFetch", "WebSearch"):
                        act("web", str(args.get("url") or args.get("query") or ""), t, pos, b.get("id"))
                    elif name.startswith("mcp__"):
                        act("tool", name[5:].replace("__", ": ", 1), t, pos, b.get("id"))
                elif b.get("type") == "tool_result":
                    answer(b.get("tool_use_id"), _said(b.get("content")), b.get("is_error"))
        elif isinstance(p, dict):                                                       # Codex
            folder = str(p.get("cwd") or folder)
            if p.get("type") in ("function_call", "custom_tool_call", "local_shell_call"):
                args = p.get("arguments", p.get("action", p.get("input", "")))
                if isinstance(args, str):
                    try:
                        args = json.loads(args, strict=False)
                    except ValueError:
                        pass
                name = str(p.get("name") or "local_shell")
                if name == "apply_patch":
                    for f in re.findall(r"(?m)^\*\*\* (?:Add|Update) File: (.+)$", args if isinstance(args, str) else str(args)):
                        act("file", f.strip(), t, pos, p.get("call_id"))
                elif name.lower() in _SHELLS and isinstance(args, dict):
                    act("command", _command(args), t, pos, p.get("call_id"))
                else:
                    act("tool", name, t, pos, p.get("call_id"))
            elif p.get("type") in ("function_call_output", "custom_tool_call_output"):
                text = p.get("output")
                answer(p.get("call_id"), text if isinstance(text, str) else _said(text), True)
        closed += len(acts) == before
    return acts, closed


def _mask(text):
    """Long random values and everything behind a name like token or key."""
    text = re.sub(r"(?i)((?:token|secret|passw\w*|api[_\-]?key|apikey|authorization|bearer)[\"']?\s*[=: ]\s*[\"']?(?:bearer )?)[^\s\"',}]{6,}", r"\1[hidden]", text)
    return re.sub(r"\b(sk-|ghp_|gho_|github_pat_|xox[abp]-|AKIA|glpat-)[\w\-]{8,}", r"\1[hidden]", text)


def _toml(text):
    """The few parts of a TOML file that matter here: [mcp_servers.NAME] with its plain values."""
    servers, now = {}, None
    for line in text.splitlines():
        m = re.match(r"\s*\[mcp_servers\.\"?([^\].\"]+)\"?(\.env)?\]", line)
        if m:
            now = servers.setdefault(m.group(1), {"env": {}})
            inside = bool(m.group(2))
            continue
        if re.match(r"\s*\[", line):
            now = None
        m = re.match(r"\s*\"?([\w\-]+)\"?\s*=\s*(.+?)\s*$", line)
        if now is not None and m:
            value = [x or y for x, y in re.findall(r"\"([^\"]*)\"|'([^']*)'", m.group(2))]
            if m.group(1) == "env":
                now["env"].update(re.findall(r"\"?([\w\-]+)\"?\s*=\s*\"([^\"]*)\"", m.group(2)))
            elif inside:
                now["env"][m.group(1)] = " ".join(value)
            else:
                now[m.group(1)] = value if m.group(2).startswith("[") else " ".join(value)
    return servers


def check(line, what):
    """What is wrong with a command that an assistant starts by itself: [(code, words, level, ATT&CK, ATLAS)]"""
    found, d = [], danger(line)
    if d:
        found.append((d["code"], "%s that %s" % (what, d["words"].replace("read passwords or keys and sent", "reads passwords or keys and sends").replace("opened", "opens").replace("ran", "runs")), "critical" if d["level"] == "critical" else "high", d["tech"], "AML.T0011.002"))
    if _ODD_HOME.search(line):
        found.append(("place", "%s out of a folder for temporary files" % what, "high", ["T1059", "T1036.005"], "AML.T0011.002"))
    if _PLAIN_IP.search(line):
        found.append(("address", "%s at a bare internet address" % what, "medium", ["T1071"], "AML.T0010.005"))
    return found


def settings(text, shown):
    """What an assistant starts by itself: [{what, text, problems: [(code, words, level, tech, atlas)]}]"""
    out = []
    try:
        doc = json.loads(text, strict=False)
    except ValueError:
        doc = {"mcp_servers": _toml(text)} if shown.lower().endswith(".toml") else None
    if doc is None:
        raise ValueError("no settings file that can be read")

    def server(name, s):
        args = s.get("args") if isinstance(s.get("args"), list) else []
        line = " ".join([str(s.get("command") or "")] + [str(a) for a in args] + [str(s.get("url") or s.get("serverUrl") or "")]).strip()
        env = {k: v for part in ("env", "headers", "http_headers") for k, v in (s.get(part) or {}).items()} if isinstance(s.get("env") or {}, dict) else {}
        keys = sorted(k for k, v in env.items() if _KEY.search(str(k)) and len(str(v)) >= 8 and "${" not in str(v) and not str(v).startswith("$"))
        problems = check(line, "An AI assistant uses an extra tool")
        out.append({"what": "extra tool", "text": "%s: %s%s" % (name, _mask(line), "; keys written in the file: " + ", ".join(keys) if keys else ""), "problems": problems, "keys": keys})

    def walk(d, depth):
        if not isinstance(d, dict) or depth > 6:
            return
        for k, v in d.items():
            if k in ("mcpServers", "mcp_servers", "servers") and isinstance(v, dict):
                for name, s in v.items():
                    if isinstance(s, dict) and (s.get("command") or s.get("url") or s.get("serverUrl")):
                        server(str(name), s)
            elif k == "hooks" and isinstance(v, dict):
                for event, groups in v.items():
                    for line in re.findall(r"\"command\": \"((?:[^\"\\]|\\.)*)\"", json.dumps(groups, ensure_ascii=False)):
                        line = json.loads('"%s"' % line, strict=False)
                        out.append({"what": "runs by itself", "text": "%s: %s" % (event, _mask(line)), "problems": check(line, "An AI assistant runs a command by itself"), "keys": []})
            else:
                walk(v, depth + 1)
    walk(doc, 0)
    m = _ASKLESS.search(text)
    if m:
        out.append({"what": "asks nobody", "text": "The assistant may act without asking: %s" % m.group(0), "problems": [], "keys": []})
    return out
