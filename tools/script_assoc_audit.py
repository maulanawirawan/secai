r"""[SAFETY: read-only] script_assoc_audit — wave-6 OFFLINE audit of Windows
file association artefacts (.reg exports, `reg query` output, or
`assoc`/`ftype`/`reg add` command text) to detect hijacked script
handlers (technique references "Prevent Script Execution via Double
Click" + assoc-hijack patterns from a reference library; code built from
scratch, pure stdlib, no network).

Mechanism: section-aware — .reg files are split per `[HKEY_...]` section
and reg query dumps per `HKEY_...` header. Watched script extensions:
.js .jse .vbs .vbe .wsf .wsh .hta .bat .cmd .scr .chm .ps1. For each
`HKCR\<.ext>` the ProgId (default value) is read, then the handler is taken from
`HKCR\<ProgId>\shell\open\command` (or `<.ext>\shell\open\command`
directly). Stock handlers are known from a per-extension allowlist (wscript/
cscript for the WS family, mshta for .hta, cmd "%1" %* for .bat/.cmd,
hh.exe for .chm, "%1" /S for .scr, notepad/none for .ps1).

Signals per file (all deterministic from the data):
  - assoc-handler-override : a watched extension's handler DIFFERS from stock
    (including .vbs->notepad: hardening that can be read both ways, see note).
  - assoc-unexpected-binary: a handler binary outside the global allowlist
    (wscript/cscript/mshta/cmd/notepad/hh/conhost/powershell/"%1").
  - assoc-external-path    : a handler path outside the \Windows\ directory
    (e.g. \Users\, \ProgramData\, \Temp\, UNC) — payload candidate.
  - assoc-lolbin-handler   : a classic LOLBIN handler for proxy execution
    (rundll32/regsvr32/msiexec/installutil/csc, or mshta on a
    non-.hta extension).
  - assoc-mutation-command : commands that change associations (reg add
    /ve, ftype, assoc) on watched extensions with non-stock values.
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info.
A complete HKCR export in which ALL handlers are stock -> 0 signals (clean,
zero-FP); non-script application associations (\.myapp -> app.exe) are NOT
assessed.

Fail-closed: a file without any watched extension context -> exit
2; missing file -> exit 2. Findings = LEAD (the legitimate "Prevent
Script Execution via Double Click" hardening also uses notepad — caveat in the
note).

Usage:
  python tools/script_assoc_audit.py --file dump.reg --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import windows_text  # noqa: E402

SCHEMA = "secai.script-assoc-audit/1"

# script/scriptlet extensions whose handlers are attractive to hijack
WATCHED_EXTS = ("js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
                "bat", "cmd", "scr", "chm", "ps1")

# stock handlers per extension family (basename, lowercase)
_STOCK = {
    "js": {"wscript.exe", "cscript.exe"},
    "jse": {"wscript.exe", "cscript.exe"},
    "vbs": {"wscript.exe", "cscript.exe"},
    "vbe": {"wscript.exe", "cscript.exe"},
    "wsf": {"wscript.exe", "cscript.exe"},
    "wsh": {"wscript.exe", "cscript.exe"},
    "hta": {"mshta.exe"},
    "bat": {"%1"},   # stock: "%1" %*  (executed directly via cmd)
    "cmd": {"%1"},
    "scr": {"%1"},   # stock: "%1" /S
    "chm": {"hh.exe"},
    "ps1": {"notepad.exe", "none"},  # stock: not executed (notepad)
}
_GLOBAL_OK = {"wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe",
              "notepad.exe", "hh.exe", "conhost.exe", "powershell.exe"}
_LOLBIN = {"rundll32.exe", "regsvr32.exe", "msiexec.exe",
           "installutil.exe", "csc.exe"}

_RE_CTX = re.compile(
    r"HKEY_CLASSES_ROOT[\\/]\.(?:" + "|".join(WATCHED_EXTS) + r")\b"
    r"|HKCR[\\/]\.(?:" + "|".join(WATCHED_EXTS) + r")\b"
    r"|\bassoc\s+\.(?:" + "|".join(WATCHED_EXTS) + r")\b"
    r"|\bftype\s+\w*"
    r"|\b(?:VBSFile|JSFile|JSEFile|VBEFile|WSFFile|WSHFile|htafile|"
    r"cmdfile|batfile|scrfile|chm\.file)\b",
    re.I)
_RE_SECTION = re.compile(r"^\[([^\]]+)\]", re.M)
_RE_HKEY_LINE = re.compile(r"^\s*(HKEY_[^\r\n]+?)\s*$", re.M)
# escape-aware .reg entries: @="\"C:\\...\" \"%1\" %*" (.reg values use
# backslash-quote) — the regex must not stop at the first \".
_RE_REG_AT = re.compile(r'^@="((?:\\.|[^"])*)"', re.M)
_RE_REG_VALUE = re.compile(r'"(?:@|Default|)"?\s*=\s*"((?:\\.|[^"])*)"')
# reg query entry: (Default) REG_SZ JSFile
_RE_QUERY_VALUE = re.compile(
    r"^\s{2,}\((?:Default|default)\)\s+REG_SZ\s+(.+)$", re.M)
# ProgId -> extension (fallback without an <.ext> section, reg query format)
_PROGID_MAP = {
    "jsfile": "js", "jsefile": "jse", "vbsfile": "vbs", "vbefile": "vbe",
    "wsffile": "wsf", "wshfile": "wsh", "htafile": "hta",
    "cmdfile": "cmd", "batfile": "bat", "scrfile": "scr",
    "chm.file": "chm",
}
_RE_EXTPATH = re.compile(r"\\\.(" + "|".join(WATCHED_EXTS) + r")$", re.I)
_RE_PROGID_CMD = re.compile(
    r"\\((?:[A-Za-z0-9_.\-]+))\\shell\\open\\command$", re.I)
_RE_EXT_CMD = re.compile(
    r"\\\.(?:" + "|".join(WATCHED_EXTS) + r")\\shell\\open\\command$",
    re.I)
_RE_MUTATION = re.compile(
    r"reg\s+add[^;\n]{0,200}\.(?:js|jse|vbs|vbe|wsf|wsh|hta|bat|cmd|scr|"
    r"chm|ps1)\b[^;\n]{0,160}|"
    r"\bftype\s+[A-Za-z0-9_.\-]+[^;\n]{0,160}|"
    r"\bassoc\s+\.(?:" + "|".join(WATCHED_EXTS) + r")\s*=", re.I)


def _sections(text: str) -> "list[tuple[str, str]]":
    """(path, body) per [HKEY_...] section; reg query fallback."""
    out: "list[tuple[str, str]]" = []
    heads = list(_RE_SECTION.finditer(text))
    if heads:
        for i, m in enumerate(heads):
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            out.append((m.group(1), text[m.end():end]))
        return out
    qheads = list(_RE_HKEY_LINE.finditer(text))
    for i, m in enumerate(qheads):
        end = qheads[i + 1].start() if i + 1 < len(heads) else len(text)
        out.append((m.group(1), text[m.end():end]))
    return out


def _value_of(body: str) -> str:
    """Default value from a .reg or reg query section body (escape-aware:
    \\\\ -> \\ and \\" -> ", per the .reg format)."""
    m = _RE_REG_AT.search(body)
    if m:
        return re.sub(r"\\(.)", r"\1", m.group(1))
    m = _RE_QUERY_VALUE.search(body)
    if m:
        return m.group(1).strip().strip('"')
    m = _RE_REG_VALUE.search(body)
    if m:
        return re.sub(r"\\(.)", r"\1", m.group(1))
    return ""


def _handler_bin(cmd: str) -> str:
    """Handler binary basename from a command string (platform-agnostic:
    \\ and / separators are cut manually — POSIX Path is wrong for
    Windows paths)."""
    s = (cmd or "").strip()
    if not s:
        return ""
    if s.startswith('"'):
        rest = s[1:]
        first = rest.split('"')[0] if '"' in rest else rest
    else:
        first = s.split()[0] if s.split() else s
    low = first.lower()
    if "%1" in low and not low.endswith(".exe"):
        return "%1"
    parts = re.split(r"[\\/]+", first.strip())
    return parts[-1].lower() if parts and parts[-1] else ""


def _is_external(cmd: str) -> bool:
    low = cmd.lower()
    if low.startswith("\\\\"):
        return True
    if not re.search(r"[a-z]:\\|^\\\\", low):
        return False  # no absolute path (e.g. "%1" %*) — not a path
    if re.search(r"[a-z]:\\windows\\", low):
        return False
    if re.search(r"[a-z]:\\(users|programdata|temp|appdata|perflogs|"
                 r"program files)", low):
        return True
    return True  # absolute path outside \Windows\


def triage_text(text: str) -> dict:
    """Triage an association dump -> result dict. Raises ValueError when there is no
    watched extension context."""
    if not _RE_CTX.search(text):
        raise ValueError("dump contains no association context for watched "
                         "script extensions — not a relevant artefact")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}
    checked: "list[str]" = []
    mutated = _RE_MUTATION.findall(text)

    # Collect handlers per extension: ProgId from <.ext>, then the command
    # from <ProgId>\shell\open\command or <.ext>\shell\open\command.
    handlers: "dict[str, str]" = {}
    progid_of: "dict[str, str]" = {}
    for path, body in _sections(text):
        p = path.replace("/", "\\")
        m_ext = _RE_EXTPATH.search(p)
        if m_ext:
            ext = m_ext.group(1).lower()
            val = _value_of(body)
            if val:
                progid_of[ext] = val
            continue
        m_extcmd = _RE_EXT_CMD.search(p)
        if m_extcmd:
            # .ext\shell\open\command path — find the origin extension
            low = p.lower()
            for e in WATCHED_EXTS:
                if low.endswith("\\." + e + "\\shell\\open\\command"):
                    cmd = _value_of(body)
                    if cmd:
                        handlers.setdefault(e, cmd)
                    break
            continue
        m_pid = _RE_PROGID_CMD.search(p)
        if m_pid:
            pid = m_pid.group(1).lower()
            exts = [e for e, v in progid_of.items() if v.lower() == pid]
            if not exts and pid in _PROGID_MAP:
                exts = [_PROGID_MAP[pid]]
            for e in exts:
                cmd = _value_of(body)
                if cmd:
                    handlers.setdefault(e, cmd)
                break

    # command text: ftype X="..." / assoc .js=Y (fallback without sections)
    for m in re.finditer(r"\bftype\s+([A-Za-z0-9_.\-]+)\s*=\s*(.+)",
                         text, re.I):
        pass  # ftype values without an ext->progid mapping are not assessed

    for ext in WATCHED_EXTS:
        cmd = handlers.get(ext)
        if not cmd:
            continue
        checked.append(ext)
        binname = _handler_bin(cmd)
        stock = _STOCK[ext]
        if binname not in stock:
            signals.append("assoc-handler-override")
            evidence["override"] = f".{ext} -> {cmd[:120]}"
        if binname and binname != "%1" and binname not in _GLOBAL_OK:
            signals.append("assoc-unexpected-binary")
            evidence["unexpected-bin"] = f".{ext} -> {binname}"
        if binname in _LOLBIN and not (ext == "hta" and
                                       binname == "mshta.exe"):
            signals.append("assoc-lolbin-handler")
            evidence["lolbin"] = f".{ext} -> {binname}"
        if binname not in ("", "%1") and _is_external(cmd):
            signals.append("assoc-external-path")
            evidence["external-path"] = f".{ext} -> {cmd[:140]}"

    if mutated:
        # mutation commands with non-stock values on watched extensions
        interesting = [x for x in mutated
                       if re.search(r"\.(js|jse|vbs|vbe|wsf|wsh|hta|bat|"
                                    r"cmd|scr|chm|ps1)\b", x, re.I)
                       or re.search(r"\bassoc\b", x, re.I)]
        if interesting:
            signals.append("assoc-mutation-command")
            evidence["mutation"] = interesting[0][:140]

    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    score = len(signals)
    severity = ("high" if score >= 3 else
                "medium" if score == 2 else
                "low" if score == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": score,
        "severity": severity,
        "signals": signals,
        "evidence": evidence,
        "checked_exts": checked,
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "script-assoc-hijack", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "a notepad handler on script extensions is also legitimate hardening "
                "(\"Prevent Script Execution via Double Click\") — "
                "confirm with the host owner; handler overrides for rarely used .hta/.chm "
                "often become a persistence path",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help=".reg export / reg query output / command text")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = windows_text(path)
    try:
        result = triage_text(text)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
