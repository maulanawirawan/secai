r"""[SAFETY: read-only] remote_access_triage — "pintu yang terbuka": triase
OFFLINE snapshot host (Windows/macOS/Linux) untuk akses jarak jauh yang
bisa dipakai penyerang atau pelaku penguntitan: alat remote/RMM
terpasang atau berjalan, dan layanan remote yang mendengarkan di luar
loopback. TANPA jaringan; hanya membaca file ekspor.

Input (semuanya opsional, minimal satu; jenis yang tidak diberikan =
UNKNOWN, bukan aman):
  --listening FILE  netstat -ano | ss -tlnp | lsof -iTCP -sTCP:LISTEN |
                    Get-NetTCPConnection (CSV/teks)
  --programs  FILE  daftar program terpasang (Get-Package, wmic product,
                    registry Uninstall export, dpkg -l, rpm -qa,
                    ls /Applications, brew list) — teks/CSV apa pun
  --processes FILE  tasklist /v | ps aux | Get-Process
  --services  FILE  sc query | Get-Service | systemctl list-units |
                    launchctl list

Cek (verdict = LEAD; banyak dipakai IT secara sah — tandai yang dikenal
dengan --allow NAMA):
  remote-tool-running   (high)  : alat remote/RMM sedang berjalan
  remote-tool-service   (high)  : alat remote/RMM terpasang sebagai
                                  layanan (bertahan setelah reboot)
  remote-tool-installed (medium): alat remote/RMM terpasang
  listen-telnet         (high)  : port 23 mendengarkan di luar loopback
  listen-remote-desktop (medium): RDP 3389 / VNC 5900-5903 / ARD 3283 /
                                  port bawaan alat remote di luar loopback
  listen-remote-shell   (medium): WinRM 5985/5986, SSH 22 di luar loopback
  listen-smb            (medium): SMB 445/139 di luar loopback

Exit: 0 tanpa temuan >= --fail-on dan keempat input diberikan;
      1 ada temuan >= --fail-on (default high);
      3 tanpa temuan tetapi ada input yang tidak diberikan;
      2 error input.

Pemakaian:
  python tools/remote_access_triage.py --listening netstat.txt \
      --programs programs.csv --processes tasklist.txt --services svc.txt
  python tools/remote_access_triage.py --processes ps.txt --allow anydesk
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.remote-access-triage/1"
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
MAX_BYTES = 64 * 1024 * 1024
KINDS = ("listening", "programs", "processes", "services")

# nama kanonik -> pola (dicocokkan case-insensitive di nama program/proses/
# layanan). Pola sengaja spesifik agar kata umum ("remote") tidak memicu.
REMOTE_TOOLS: dict[str, str] = {
    "anydesk": r"\banydesk\b",
    "teamviewer": r"\bteamviewer(?:_service|_desktop)?\b",
    "rustdesk": r"\brustdesk\b",
    "screenconnect": r"screenconnect|connectwise control",
    "splashtop": r"\bsplashtop|\bsrservice\b|\bsrmanager\b",
    "atera": r"\bateraagent\b|\batera agent\b",
    "netsupport": r"netsupport manager|\bclient32(?:\.exe)?\b",
    "logmein": r"\blogmein\b|\blmiguardian",
    "goto-resolve": r"goto resolve|gotoassist|\bg2ax_",
    "ammyy": r"\bammyy\b|\baa_v3\b",
    "supremo": r"\bsupremo(?:service)?\b",
    "meshcentral": r"\bmeshagent\b|meshcentral",
    "tightvnc": r"\btightvnc|\btvnserver\b",
    "ultravnc": r"\bultravnc|\bwinvnc\b",
    "realvnc": r"\brealvnc|\bvncserver(?:-x11)?\b|\bvncagent\b",
    "chrome-remote-desktop": r"chrome remote desktop|remoting_host|"
                             r"chrome-remote-desktop",
    "zoho-assist": r"zoho assist|zohomeeting|\bza_connect\b",
    "kaseya": r"\bkaseya\b|\bagentmon\b",
    "n-able": r"\bn-able\b|take control agent|\bbasupsrvc\b",
    "tactical-rmm": r"tacticalrmm|tacticalagent",
    "dwservice": r"\bdwservice\b|\bdwagent\b",
    "todesk": r"\btodesk\b",
    "sunlogin": r"sunlogin|\bawesun\b|\boray\b",
    "ultraviewer": r"\bultraviewer\b",
    "remotepc": r"\bremotepc\b",
    "beyondtrust": r"\bbomgar\b|beyondtrust remote",
    "parsec": r"\bparsecd\b|\bparsec\b",
    "quasar-like-rat": r"\bquasar(?:rat)?\b|\bxworm\b|\basyncrat\b|"
                       r"\bremcos\b|\bnjrat\b|\bdcrat\b",
}
TOOL_RX = {k: re.compile(v, re.I) for k, v in REMOTE_TOOLS.items()}
RAT_TOOLS = frozenset({"quasar-like-rat"})

PORTS: dict[int, tuple[str, str, str]] = {
    23: ("listen-telnet", "high", "Telnet (tanpa enkripsi)"),
    3389: ("listen-remote-desktop", "medium", "RDP"),
    5900: ("listen-remote-desktop", "medium", "VNC"),
    5901: ("listen-remote-desktop", "medium", "VNC"),
    5902: ("listen-remote-desktop", "medium", "VNC"),
    5903: ("listen-remote-desktop", "medium", "VNC"),
    3283: ("listen-remote-desktop", "medium", "Apple Remote Desktop"),
    5938: ("listen-remote-desktop", "medium", "TeamViewer"),
    7070: ("listen-remote-desktop", "medium", "AnyDesk"),
    21118: ("listen-remote-desktop", "medium", "RustDesk"),
    5985: ("listen-remote-shell", "medium", "WinRM HTTP"),
    5986: ("listen-remote-shell", "medium", "WinRM HTTPS"),
    22: ("listen-remote-shell", "medium", "SSH"),
    445: ("listen-smb", "medium", "SMB"),
    139: ("listen-smb", "medium", "NetBIOS/SMB"),
}
ADDR_PORT_RE = re.compile(
    r"(?P<addr>\[[0-9a-fA-F:.%a-z]*\]|\*|[0-9]{1,3}(?:\.[0-9]{1,3}){3}|"
    r"[0-9a-fA-F:]*::[0-9a-fA-F:]*|0\.0\.0\.0|localhost)"
    r"[:.](?P<port>\d{1,5})\b")
LISTEN_HINT = re.compile(r"\bLISTEN(?:ING)?\b|\bLISTEN\)", re.I)


def _f(check: str, severity: str, message: str, **extra) -> dict:
    return {"check": check, "severity": severity, "message": message, **extra}


def read(path: Path) -> list[str]:
    if not path.is_file():
        raise ValueError(f"file tidak ada: {path}")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"file terlalu besar: {path}")
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-16"):
        try:
            text = raw.decode(enc)
            if enc == "utf-16" and "\x00" in text:
                continue
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("latin-1")
    return text.splitlines()


def is_exposed(addr: str) -> bool:
    a = addr.strip("[]").split("%")[0].lower()
    if a in ("*", "", "0.0.0.0", "::"):
        return True
    if a == "localhost":
        return False
    try:
        return not ipaddress.ip_address(a).is_loopback
    except ValueError:
        return True


def parse_listening(lines: list[str]) -> list[tuple[str, int, str]]:
    out = []
    csv_listen = any("Listen" in ln and "," in ln for ln in lines[:50])
    for ln in lines:
        if not (LISTEN_HINT.search(ln) or csv_listen):
            continue
        if csv_listen and "Listen" not in ln:
            continue
        if "," in ln and csv_listen:
            cols = [c.strip().strip('"') for c in ln.split(",")]
            nums = [c for c in cols if c.isdigit()]
            addrs = [c for c in cols if re.fullmatch(
                r"[0-9a-fA-F:.]+|\*", c) and not c.isdigit()]
            if addrs and nums:
                out.append((addrs[0], int(nums[0]), ln.strip()))
            continue
        m = ADDR_PORT_RE.search(ln)
        if m:
            out.append((m.group("addr"), int(m.group("port")), ln.strip()))
    return out


def analyze(inputs: dict[str, list[str]], allow: set[str]
            ) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    coverage = {k: ("checked" if k in inputs else "UNKNOWN (tidak diberikan)")
                for k in KINDS}
    seen: set[tuple[str, str]] = set()
    plan = (("processes", "remote-tool-running", "high", "berjalan"),
            ("services", "remote-tool-service", "high",
             "terpasang sebagai layanan"),
            ("programs", "remote-tool-installed", "medium", "terpasang"))
    for kind, check, sev, verb in plan:
        for ln in inputs.get(kind, []):
            for tool, rx in TOOL_RX.items():
                if tool in allow or not rx.search(ln):
                    continue
                if (check, tool) in seen:
                    continue
                seen.add((check, tool))
                s = "high" if tool in RAT_TOOLS else sev
                findings.append(_f(
                    check, s, f"alat akses jarak jauh '{tool}' {verb}"
                    + (" — nama keluarga RAT yang dikenal" if tool in
                       RAT_TOOLS else " — pastikan pemilik/IT memasangnya "
                       "dengan sengaja; tandai dgn --allow bila sah"),
                    tool=tool, evidence=ln.strip()[:300]))
    if "listening" in inputs:
        for addr, port, ln in parse_listening(inputs["listening"]):
            if port not in PORTS or not is_exposed(addr):
                continue
            check, sev, label = PORTS[port]
            if (check, f"{addr}:{port}") in seen:
                continue
            seen.add((check, f"{addr}:{port}"))
            findings.append(_f(check, sev,
                               f"{label} mendengarkan di {addr}:{port} "
                               "(bukan loopback) — bisa dijangkau dari "
                               "jaringan", port=port, address=addr,
                               evidence=ln[:300]))
    return findings, coverage


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="Triase OFFLINE akses jarak jauh (alat remote/RMM & "
                    "port remote terbuka) dari snapshot host.")
    for k in KINDS:
        ap.add_argument(f"--{k}", type=Path)
    ap.add_argument("--allow", action="append", default=[],
                    help=f"alat sah yang dikenal ({', '.join(REMOTE_TOOLS)})")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    inputs: dict[str, list[str]] = {}
    try:
        for k in KINDS:
            p = getattr(args, k)
            if p is not None:
                inputs[k] = read(p)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not inputs:
        print("error: butuh minimal satu dari --listening/--programs/"
              "--processes/--services", file=sys.stderr)
        return 2
    unknown_allow = [a for a in args.allow if a not in REMOTE_TOOLS]
    if unknown_allow:
        print(f"error: --allow tidak dikenal: {', '.join(unknown_allow)}",
              file=sys.stderr)
        return 2
    findings, coverage = analyze(inputs, set(args.allow))
    missing = [k for k, v in coverage.items() if v.startswith("UNKNOWN")]
    notes = []
    if missing:
        notes.append("input tidak diberikan (UNKNOWN, bukan aman): " +
                     ", ".join(missing))
    if args.allow:
        notes.append("dikecualikan oleh --allow: " + ", ".join(args.allow))
    report = {"schema": SCHEMA,
              "stats": {"findings": len(findings),
                        "inputs": sorted(inputs)},
              "verdict": "lead" if findings else (
                  "incomplete" if missing else "no-known-exposure"),
              "findings": findings, "coverage": coverage, "notes": notes}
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
    if any(RANK[f["severity"]] >= RANK[args.fail_on] for f in findings):
        return 1
    return 3 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
