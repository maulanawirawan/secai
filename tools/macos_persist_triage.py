"""[SAFETY: read-only] macos_persist_triage — OFFLINE look at what starts by
itself on a Mac, from a copied directory tree. NO network, works on any
system.

Niche vs existing code: linux_persist_scan and win_persist_triage do this for
the other systems; remote_access_triage only looks for remote control tools.

Input: --root DIR, a copy of the host with its paths kept (Library/,
Users/NAME/Library/, etc/ ...). Missing parts are simply not judged.

Checks:
  shell-downloads-code (critical)  a launch item runs a shell that downloads
                                   or decodes code
  program-in-writable-place (high) started from /tmp, /Users/Shared, /var/tmp
                                   or Downloads
  hidden-program (high)            a path part starts with a dot
  apple-name-outside-system (high) label com.apple.* but a program that is
                                   not part of the system
  login-hook (high)                an old start method that nothing needs today
  shell-start-file-downloads-code (high)
  profile-installs-root-certificate (high), profile-redirects-traffic (medium)
  privacy-grant-to-program-path (medium)  screen, keyboard or full disk access
                                   for a plain file instead of a signed app
  sudo-without-password (medium)

Not covered: signatures (they need the system itself), kernel and system
extensions, and login items kept in the background task database.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import plistlib
import re
import sqlite3
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, run  # noqa: E402

SCHEMA = "secai.macos-persist-triage/1"
WRITABLE = re.compile(r"^(/private)?/(tmp|var/tmp|Users/Shared)/|^/Users/[^/]+/(Downloads|Desktop|Public)/", re.I)
SYSTEM = re.compile(r"^/(System|usr/(bin|sbin|libexec|lib)|bin|sbin|Library/Apple)/")
SHELL = re.compile(r"(^|/)(ba|z|da|k)?sh$|(^|/)(osascript|python[\d.]*|perl|ruby|node)$")
FETCH = re.compile(r"\b(curl|wget)\b.*(\||&&|;|-o|>\s*\S)|base64\s+(-d|-D|--decode)|\beval\b.*\$\(|do shell script|/dev/tcp/", re.I | re.S)
FETCH_RUN = re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|base64\s+(-d|-D|--decode)[^\n]*\|\s*(ba|z)?sh\b|\beval\b[^\n]*\b(curl|wget)\b", re.I)
SENSITIVE = {"kTCCServiceAccessibility": "control of the computer", "kTCCServiceSystemPolicyAllFiles": "full disk access",
             "kTCCServiceScreenCapture": "screen recording", "kTCCServiceListenEvent": "keyboard input",
             "kTCCServiceMicrophone": "microphone", "kTCCServiceCamera": "camera"}


def _load(p: Path) -> "dict | None":
    try:
        d = plistlib.loads(p.read_bytes())
        return d if isinstance(d, dict) else None
    except (plistlib.InvalidFileException, ExpatError, ValueError, OSError, OverflowError, IndexError, TypeError, AttributeError):
        return None


def judge_item(rel: str, d: dict) -> list[dict]:
    args = [str(a) for a in d.get("ProgramArguments") or []]
    prog = str(d.get("Program") or (args[0] if args else ""))
    label = str(d.get("Label") or "")
    out = []
    paths = [prog, *[a for a in args[1:] if a.startswith("/")]]
    line = " ".join(args) or prog
    if SHELL.search(prog) and FETCH.search(" ".join(args[1:])):
        out.append(finding("shell-downloads-code", "critical", f"{rel}: {line[:200]}"))
    bad = next((p for p in paths if WRITABLE.search(p)), None)
    if bad:
        out.append(finding("program-in-writable-place", "high", f"{rel}: starts {bad}"))
    else:
        hidden = next((p for p in paths if re.search(r"/\.[^/.]", p)), None)
        if hidden:
            out.append(finding("hidden-program", "high", f"{rel}: starts {hidden}"))
    if label.startswith("com.apple.") and prog and not SYSTEM.search(prog) and not prog.startswith("/Applications/"):
        out.append(finding("apple-name-outside-system", "high", f"{rel}: label {label}, program {prog}"))
    return [{**f, "file": rel} for f in out]


def judge_profile(rel: str, d: dict) -> list[dict]:
    kinds = {str(x.get("PayloadType")) for x in d.get("PayloadContent") or [] if isinstance(x, dict)}
    out = []
    if "com.apple.security.root" in kinds:
        out.append(finding("profile-installs-root-certificate", "high", f"{rel}: whoever holds the key can read encrypted traffic", file=rel))
    net = kinds & {"com.apple.proxy.http.global", "com.apple.dnsSettings.managed", "com.apple.vpn.managed", "com.apple.webcontent-filter"}
    if net:
        out.append(finding("profile-redirects-traffic", "medium", f"{rel}: {', '.join(sorted(net))}", file=rel))
    return out


def judge_tcc(rel: str, p: Path) -> list[dict]:
    db = sqlite3.connect(f"file:{p.as_posix()}?mode=ro&immutable=1", uri=True)
    try:
        cols = {r[1] for r in db.execute("pragma table_info(access)")}
        allowed = "auth_value = 2" if "auth_value" in cols else "allowed = 1"
        rows = db.execute(f"select service, client, client_type from access where {allowed}").fetchall()
    finally:
        db.close()
    return [finding("privacy-grant-to-program-path", "medium", f"{rel}: {client} has {SENSITIVE[service]}", file=rel)
            for service, client, kind in rows if kind == 1 and service in SENSITIVE and not SYSTEM.search(str(client))]


def collect(args):
    root = Path(args.root)
    if not root.is_dir():
        raise InputError(f"not a directory: {root}")
    out, bad, items, seen = [], [], 0, 0

    def rel(p: Path) -> str:
        return "/" + p.relative_to(root).as_posix()
    bases = [root, *sorted(p for p in (root / "Users").glob("*") if p.is_dir())]
    for b in bases:
        for sub in ("Library/LaunchAgents", "Library/LaunchDaemons"):
            for p in sorted((b / sub).glob("*.plist")):
                seen += 1
                d = _load(p)
                if d is None:
                    bad.append(rel(p))
                    continue
                items += 1
                out += judge_item(rel(p), d)
        for p in [b / "Library/Preferences/com.apple.loginwindow.plist"]:
            if p.is_file():
                seen += 1
                d = _load(p) or {}
                for k in ("LoginHook", "LogoutHook"):
                    if d.get(k):
                        out.append(finding("login-hook", "high", f"{rel(p)}: {k} runs {d[k]}", file=rel(p)))
        for name in (".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile", "etc/zshrc", "etc/profile"):
            p = b / name
            if p.is_file():
                seen += 1
                m = FETCH_RUN.search(p.read_text(encoding="utf-8", errors="replace"))
                if m:
                    out.append(finding("shell-start-file-downloads-code", "high", f"{rel(p)}: {m.group(0)[:160]}", file=rel(p)))
        p = b / "Library/Application Support/com.apple.TCC/TCC.db"
        if p.is_file():
            seen += 1
            try:
                out += judge_tcc(rel(p), p)
            except sqlite3.Error:
                bad.append(rel(p))
    for p in sorted(root.rglob("*.mobileconfig")):
        seen += 1
        d = _load(p)
        if d is None:
            bad.append(rel(p) + " (signed or damaged)")
        else:
            out += judge_profile(rel(p), d)
    for p in [root / "etc/sudoers", root / "private/etc/sudoers", *sorted((root / "etc/sudoers.d").glob("*"))]:
        if p.is_file():
            seen += 1
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                if "NOPASSWD" in ln and not ln.lstrip().startswith("#"):
                    out.append(finding("sudo-without-password", "medium", f"{rel(p)}: {ln.strip()[:160]}", file=rel(p)))
    if not seen:
        raise InputError(f"nothing to look at below {root}; expected Library/, Users/ or etc/")
    notes = [f"{len(bad)} file(s) unreadable, their content is unknown: {', '.join(bad[:8])}"] if bad else []
    notes.append("program signatures are not part of a file copy and were not checked")
    return out, {"launch_items": items, "files": seen, "unreadable": len(bad)}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--root", required=True, help="copied directory tree of the Mac")
    return run(argv, doc="Offline macOS persistence triage from a copied directory tree.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
