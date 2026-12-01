r"""[SAFETY: read-only] agent_cred_guard — apakah sebuah alat (AI coding tool,
ekstensi editor, paket npm/pip) membaca file login atau riwayat sesi milik
AGENT LAIN (Claude Code, Codex, Gemini CLI, Cursor, Copilot, aider, ...)?
Triase OFFLINE dua arah, TANPA jaringan:

  --code DIR    vet SEBELUM dipasang: pindai sumber/paket (JS/TS/Python/
                Go/Rust/shell) untuk rujukan ke lokasi kredensial & sesi
                agent lain, dan apakah file yang sama juga mengirim data
                keluar (fetch/axios/http/requests/net/socket).
  --events FILE bukti SESUDAH dipasang: log akses file — Procmon CSV
                (Windows), JSON/JSONL {process, path, op}, atau teks
                strace/fs_usage/auditd yang memuat path — dicocokkan dgn
                pemilik sah tiap lokasi.

Lokasi yang dijaga (pola path, case-insensitive, pemisah / atau \):
  claude-code  ~/.claude/.credentials.json, ~/.claude.json,
               ~/.claude/projects/**.jsonl (riwayat sesi)
  codex        ~/.codex/auth.json, ~/.codex/sessions/**
  gemini-cli   ~/.gemini/oauth_creds.json, ~/.gemini/tmp/**
  cursor       .../Cursor/User/globalStorage/state.vscdb
  copilot      ~/.config/github-copilot/{hosts,apps}.json
  aider        ~/.aider*.history*
  opencode     ~/.local/share/opencode/auth.json
  gh-cli       ~/.config/gh/hosts.yml

Cek --code (verdict = LEAD; pembacaan sah ada, mis. alat migrasi):
  code-reads-agent-creds  (high)  : file merujuk lokasi kredensial agent
                                    lain DAN punya jalur kirim-jaringan
  code-refs-agent-creds   (medium): merujuk lokasi kredensial tanpa jalur
                                    jaringan di file yang sama
  code-refs-agent-sessions(medium): merujuk riwayat sesi agent lain
Cek --events:
  foreign-cred-read  (high)  : proses yang BUKAN pemilik sah membuka file
                               kredensial agent
  foreign-session-read (medium): proses bukan pemilik membaca riwayat sesi
  (pemilik sah tiap lokasi: --owner LOKASI=PROSES menambah, mis. editor)

Exit: 0 tanpa temuan >= --fail-on; 1 ada; 2 error input.

Pemakaian:
  python tools/agent_cred_guard.py --code node_modules/some-ai-tool
  python tools/agent_cred_guard.py --events procmon.csv --owner codex=node.exe
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
from pathlib import Path

SCHEMA = "secai.agent-cred-guard/1"
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
MAX_FILE = 8 * 1024 * 1024
MAX_EVENTS_FILE = 512 * 1024 * 1024
CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".go", ".rs",
            ".sh", ".ps1", ".rb", ".java", ".kt", ".cs", ".php", ".lua"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv"}
S = r"[\\/]"  # path separator, both styles

# (agent, kind, regex over a path or a string literal in code, legitimate owner processes)
LOCATIONS: list[tuple[str, str, re.Pattern, tuple[str, ...]]] = [
    ("claude-code", "cred", re.compile(rf"\.claude{S}\.credentials\.json|\.claude\.json\b", re.I),
     ("claude", "claude.exe")),
    ("claude-code", "session", re.compile(rf"\.claude{S}projects{S}", re.I),
     ("claude", "claude.exe")),
    ("codex", "cred", re.compile(rf"\.codex{S}auth\.json", re.I), ("codex", "codex.exe")),
    ("codex", "session", re.compile(rf"\.codex{S}sessions\b", re.I), ("codex", "codex.exe")),
    ("gemini-cli", "cred", re.compile(rf"\.gemini{S}oauth_creds\.json", re.I),
     ("gemini", "gemini.exe")),
    ("gemini-cli", "session", re.compile(rf"\.gemini{S}tmp{S}", re.I), ("gemini", "gemini.exe")),
    ("cursor", "cred", re.compile(rf"cursor{S}user{S}globalstorage{S}state\.vscdb", re.I),
     ("cursor", "cursor.exe", "cursor helper")),
    ("copilot", "cred", re.compile(rf"github-copilot{S}(?:hosts|apps)\.json", re.I),
     ("code", "code.exe", "code helper", "copilot-language-server")),
    ("aider", "session", re.compile(r"\.aider[\w.-]*\.history", re.I), ("aider",)),
    ("opencode", "cred", re.compile(rf"opencode{S}auth\.json", re.I), ("opencode",)),
    ("gh-cli", "cred", re.compile(rf"\.config{S}gh{S}hosts\.yml|gh{S}hosts\.yml", re.I),
     ("gh", "gh.exe", "git", "git.exe")),
]
NET_RE = re.compile(
    r"\bfetch\s*\(|\baxios\b|\bhttps?\.request\s*\(|\brequests\.(?:post|put|get)\s*\(|"
    r"\burllib\.request\b|\bhttpx\.|\bnet\.(?:connect|createConnection)\b|\bWebSocket\s*\(|"
    r"\bnew\s+XMLHttpRequest\b|\bhttp\.NewRequest\b|\breqwest::|\bInvoke-WebRequest\b|"
    r"\bcurl\s+-|\bsocket\.(?:connect|send)",
    re.I)
# the ~/.claude style written in code: path.join(home, '.claude', '.credentials.json') etc.
JOIN_RE = re.compile(r"""['"](\.(?:claude|codex|gemini|aider[\w.-]*)|github-copilot|opencode|gh)['"]""")
JOIN_PARTS = {
    ".claude": [(".credentials.json", "claude-code", "cred"), ("projects", "claude-code", "session")],
    ".codex": [("auth.json", "codex", "cred"), ("sessions", "codex", "session")],
    ".gemini": [("oauth_creds.json", "gemini-cli", "cred"), ("tmp", "gemini-cli", "session")],
    "github-copilot": [("hosts.json", "copilot", "cred"), ("apps.json", "copilot", "cred")],
    "opencode": [("auth.json", "opencode", "cred")],
    "gh": [("hosts.yml", "gh-cli", "cred")],
}


def _f(check: str, severity: str, message: str, **extra) -> dict:
    return {"check": check, "severity": severity, "message": message, **extra}


def refs_in_text(text: str) -> list[tuple[str, str, str]]:
    """-> [(agent, kind, evidence)] referenced in a source file."""
    out: list[tuple[str, str, str]] = []
    for agent, kind, rx, _own in LOCATIONS:
        m = rx.search(text)
        if m:
            out.append((agent, kind, m.group(0)))
    # path.join-style references: '.claude' and '.credentials.json' as separate literals
    for m in JOIN_RE.finditer(text):
        base = m.group(1)
        for part, agent, kind in JOIN_PARTS.get(base, []):
            window = text[m.end():m.end() + 160]
            if re.search(r"""['"]""" + re.escape(part) + r"""['"]""", window):
                out.append((agent, kind, f"{base} … {part}"))
    seen, uniq = set(), []
    for r in out:
        if (r[0], r[1]) not in seen:
            seen.add((r[0], r[1]))
            uniq.append(r)
    return uniq


def scan_code(root: Path, self_agent: str | None) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    stats = {"files": 0, "skipped_large": 0}
    paths = [root] if root.is_file() else (
        Path(d) / f for d, dirs, files in os.walk(root)
        for f in files if not any(s in Path(d).parts for s in SKIP_DIRS))
    for p in paths:
        if p.suffix.lower() not in CODE_EXT:
            continue
        try:
            if p.stat().st_size > MAX_FILE:
                stats["skipped_large"] += 1
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        stats["files"] += 1
        refs = [r for r in refs_in_text(text) if r[0] != self_agent]
        if not refs:
            continue
        net = bool(NET_RE.search(text))
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        for agent, kind, ev in refs:
            if kind == "cred":
                check, sev = (("code-reads-agent-creds", "high") if net else
                              ("code-refs-agent-creds", "medium"))
                what = "file login/token"
            else:
                check, sev, what = "code-refs-agent-sessions", "medium", "riwayat sesi"
            findings.append(_f(
                check, sev, f"{rel} merujuk {what} {agent} ({ev})"
                + (" dan punya jalur kirim-jaringan di file yang sama" if net else ""),
                agent=agent, file=rel, evidence=ev, network=net))
    return findings, stats


def _norm_proc(name: str) -> str:
    return Path(name.strip().strip('"')).name.lower()


def parse_events(path: Path) -> list[tuple[str, str, str]]:
    """-> [(process, path, op)] from Procmon CSV, JSON/JSONL or free text."""
    if path.stat().st_size > MAX_EVENTS_FILE:
        raise ValueError(f"file terlalu besar: {path}")
    raw = path.read_text(encoding="utf-8-sig", errors="replace")
    s = raw.lstrip()
    events: list[tuple[str, str, str]] = []
    if s.startswith("[") or s.startswith("{"):
        objs = []
        if s.startswith("["):
            objs = json.loads(s)
        else:
            for line in raw.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        objs.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        for o in objs:
            if isinstance(o, dict):
                proc = str(o.get("process") or o.get("Process Name") or o.get("exe") or o.get("comm") or "")
                p = str(o.get("path") or o.get("Path") or o.get("file") or o.get("name") or "")
                op = str(o.get("op") or o.get("Operation") or o.get("syscall") or "")
                if proc and p:
                    events.append((proc, p, op))
        return events
    head = raw[:400]
    if "Process Name" in head and "Path" in head:
        for row in csv.DictReader(io.StringIO(raw)):
            proc, p = row.get("Process Name", ""), row.get("Path", "")
            if proc and p:
                events.append((proc, p, row.get("Operation", "")))
        return events
    # free text: strace "open(\"/home/u/.codex/auth.json\"" with a leading process, fs_usage, auditd
    for line in raw.splitlines():
        pm = re.search(r'(?:exe|comm)="?([^"\s]+)"?', line) or re.match(r"\s*(?:\d+\s+)?([\w.+-]+)(?:\[\d+\])?[:\s]", line)
        for agent, kind, rx, _own in LOCATIONS:
            m = rx.search(line)
            if m and pm:
                pth = re.search(r"""["']?([^"'\s]*""" + re.escape(m.group(0)) + r"""[^"'\s]*)""", line)
                events.append((pm.group(1), pth.group(1) if pth else m.group(0), "text"))
                break
    return events


def check_events(events: list[tuple[str, str, str]], extra_owners: dict[str, set[str]]
                 ) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for proc, p, op in events:
        pn = _norm_proc(proc)
        for agent, kind, rx, owners in LOCATIONS:
            if not rx.search(p):
                continue
            allowed = {o.lower() for o in owners} | extra_owners.get(agent, set())
            if pn in allowed or pn.removesuffix(".exe") in allowed:
                break
            key = (pn, agent, kind)
            if key in seen:
                break
            seen.add(key)
            check, sev = (("foreign-cred-read", "high") if kind == "cred"
                          else ("foreign-session-read", "medium"))
            findings.append(_f(check, sev,
                               f"proses {pn} membuka {'kredensial' if kind == 'cred' else 'riwayat sesi'} "
                               f"{agent}: {p}", process=pn, agent=agent, path=p, op=op))
            break
    return findings


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="Deteksi alat yang membaca login/sesi agent AI lain — "
                    "offline, read-only.")
    ap.add_argument("--code", type=Path, help="direktori/file sumber alat")
    ap.add_argument("--events", type=Path, help="log akses file")
    ap.add_argument("--self-agent", help="agent milik alat yang divet sendiri "
                                         "(rujukannya ke lokasi sendiri bukan temuan)")
    ap.add_argument("--owner", action="append", default=[],
                    help="AGENT=PROSES pemilik sah tambahan (boleh berulang)")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"], default="high")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not args.code and not args.events:
        print("error: butuh --code atau --events", file=sys.stderr)
        return 2
    agents = {a for a, *_ in LOCATIONS}
    owners: dict[str, set[str]] = {}
    for o in args.owner:
        if "=" not in o or o.split("=", 1)[0] not in agents:
            print(f"error: --owner harus AGENT=PROSES dgn AGENT salah satu dari "
                  f"{', '.join(sorted(agents))}", file=sys.stderr)
            return 2
        a, pr = o.split("=", 1)
        owners.setdefault(a, set()).add(pr.lower())
    findings: list[dict] = []
    stats: dict = {}
    try:
        if args.code:
            if not args.code.exists():
                raise ValueError(f"tidak ada: {args.code}")
            f, st = scan_code(args.code, args.self_agent)
            findings += f
            stats["code"] = st
            if st["files"] == 0:
                raise ValueError("nol file sumber terbaca di --code")
        if args.events:
            if not args.events.is_file():
                raise ValueError(f"tidak ada: {args.events}")
            ev = parse_events(args.events)
            stats["events"] = len(ev)
            if not ev:
                raise ValueError("nol event akses file ter-parse dari --events")
            findings += check_events(ev, owners)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    notes = ["rujukan di kode = LEAD: alat migrasi/impor sah bisa membaca lokasi "
             "agent lain; yang penting apakah pengguna diberi tahu & datanya "
             "dikirim keluar"]
    if args.events:
        notes.append("--events hanya melihat apa yang direkam log; akses yang tidak "
                     "tercatat bukan berarti tidak terjadi")
    report = {"schema": SCHEMA, "stats": stats, "findings": findings,
              "verdict": "lead" if findings else "no-foreign-access-seen",
              "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: {f['message']}")
        print(f"-- {len(findings)} temuan; verdict={report['verdict']}")
        for n in notes:
            print(f"note: {n}")
    return 1 if any(RANK[f["severity"]] >= RANK[args.fail_on] for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
