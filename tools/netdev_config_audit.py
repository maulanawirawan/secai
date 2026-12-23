"""[SAFETY: read-only] netdev_config_audit — OFFLINE audit of router, switch
and firewall configurations. NO network.

Understood, recognised by content: Cisco IOS / IOS-XE (`show running-config`),
Junos in `set` form, and iptables (`iptables-save`).

Niche vs existing code: terraform_audit, gcp_fw_audit and netpol_audit read
cloud and cluster rules. Nothing read the devices themselves.

Checks: telnet-enabled (high), management-open-to-all (high; no source limit
on remote login), weak-password-storage (high for clear text, medium for the
reversible type 7), snmp-community (medium; high with write access or a
default name), web-management-http (medium), old-ssh-version (medium),
rule-allows-everything (high), default-policy-accept (high),
session-never-ends (low), no-remote-logging (medium), no-time-source (low),
no-central-login (low).

Passwords and community names never appear in the output. An absent line
means the vendor default, which differs between versions; the "no-..."
checks therefore say what is not configured, not what the device does.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, run, windows_text  # noqa: E402

SCHEMA = "secai.netdev-config-audit/1"
MGMT_PORTS = {"22", "23", "3389", "8443", "8080", "161", "10000"}


def _kind(text: str) -> "str | None":
    if re.search(r"^\*(filter|nat|mangle)\s*$", text, re.M) and re.search(r"^:INPUT\s", text, re.M):
        return "iptables"
    if len(re.findall(r"^set (system|interfaces|security|snmp|firewall|protocols|policy-options)\s", text, re.M)) >= 2:
        return "junos"
    if re.search(r"^hostname \S+", text, re.M) and re.search(r"^(line vty|interface |version \d|ip access-list|enable )", text, re.M):
        return "ios"
    return None


def _community(name: str, write: bool, limited: bool, where: str) -> dict:
    default = name.lower() in ("public", "private", "cisco", "admin")
    return finding("snmp-community", "high" if write or default else "medium",
                   f"{where}: SNMP community with {'write' if write else 'read'} access" + (" and a default name" if default else "")
                   + ("" if limited else ", no source limit") + "; use SNMPv3 with encryption")


def audit_ios(text: str) -> list[dict]:
    out = []
    lines = [ln.rstrip() for ln in text.splitlines()]
    blocks: dict[str, list[str]] = {}
    head = ""
    for ln in lines:
        if ln and not ln.startswith(" "):
            head = ln
            blocks.setdefault(head, [])
        elif ln.strip():
            blocks.setdefault(head, []).append(ln.strip())

    def has(rx: str) -> bool:
        return any(re.match(rx, h) for h in blocks)
    for h, body in blocks.items():
        if h.startswith("line vty"):
            t = next((b for b in body if b.startswith("transport input")), "")
            if re.search(r"\b(telnet|all)\b", t):
                out.append(finding("telnet-enabled", "high", f"{h}: {t}"))
            if t != "transport input none" and not any(re.match(r"(ipv6 )?access-class \S+ in", b) for b in body):
                out.append(finding("management-open-to-all", "high", f"{h}: no access-class limits who can connect"))
        if h.startswith("line ") and any(re.match(r"exec-timeout 0( 0)?$", b) for b in body):
            out.append(finding("session-never-ends", "low", f"{h}: exec-timeout 0"))
        if h.startswith("line ") and any(re.match(r"password (0 )?[^7\s]", b) for b in body):
            out.append(finding("weak-password-storage", "high", f"{h}: password in clear text"))
        if re.match(r"ip access-list|ipv6 access-list", h):
            for b in body:
                if re.match(r"(\d+ )?permit (ip|ipv6) any any\b", b):
                    out.append(finding("rule-allows-everything", "high", f"{h}: {b}"))
        if re.match(r"access-list \S+ permit ip any any\b", h):
            out.append(finding("rule-allows-everything", "high", h))
        m = re.match(r"(enable password|username \S+ (?:privilege \d+ )?password)(?: (\d))? ", h)
        if m:
            seven = m.group(2) == "7"
            out.append(finding("weak-password-storage", "medium" if seven else "high", f"{m.group(1)}: "
                               + ("type 7 is reversible" if seven else "clear text") + "; use secret with type 8 or 9"))
        m = re.match(r"snmp-server community (\S+)(?: view \S+)?(?: (RO|RW))?(?: (\S+))?", h, re.I)
        if m:
            out.append(_community(m.group(1), (m.group(2) or "RO").upper() == "RW", bool(m.group(3)), "snmp-server"))
    if has(r"ip http server$"):
        out.append(finding("web-management-http", "medium", "ip http server: management over unencrypted HTTP"))
    if has(r"ip ssh version 1$"):
        out.append(finding("old-ssh-version", "medium", "ip ssh version 1"))
    if not has(r"logging (host )?\d|logging host "):
        out.append(finding("no-remote-logging", "medium", "no remote log server is configured"))
    if not has(r"ntp (server|peer|pool) "):
        out.append(finding("no-time-source", "low", "no time server is configured; log times cannot be compared"))
    if not has(r"aaa new-model$"):
        out.append(finding("no-central-login", "low", "aaa new-model is missing; logins are local only"))
    return out


def audit_junos(text: str) -> list[dict]:
    out = []
    rows = [ln.strip() for ln in text.splitlines() if ln.startswith("set ")]

    def has(rx: str) -> bool:
        return any(re.match(rx, r) for r in rows)
    for r in rows:
        if re.match(r"set system services (telnet|ftp|rlogin|finger)\b", r):
            out.append(finding("telnet-enabled", "high", r))
        if re.match(r"set system services web-management http(\s|$)", r):
            out.append(finding("web-management-http", "medium", r))
        if re.match(r"set system services ssh protocol-version v1\b", r):
            out.append(finding("old-ssh-version", "medium", r))
        m = re.match(r'set snmp community "?([^"\s]+)"?(?: authorization (read-only|read-write))?', r)
        if m and (m.group(2) or not has(rf'set snmp community "?{re.escape(m.group(1))}"? authorization')):
            limited = has(rf'set snmp community "?{re.escape(m.group(1))}"? clients ')
            out.append(_community(m.group(1), m.group(2) == "read-write", limited, "snmp"))
        if re.search(r"plain-text-password-value|(?<!encrypted-)password \"?\$?[^$\"]{1,40}\"?$", r) and "encrypted" not in r and "secret" not in r:
            out.append(finding("weak-password-storage", "high", r.split(" password")[0] + ": clear text"))
    pol: dict[str, set] = {}
    for r in rows:
        m = re.match(r"set security policies (.+? policy \S+) (match|then) (.+)", r)
        if m:
            pol.setdefault(m.group(1), set()).add(m.group(3))
    for name, parts in pol.items():
        if {"source-address any", "destination-address any", "application any"} <= parts and any(p.startswith("permit") for p in parts):
            out.append(finding("rule-allows-everything", "high", f"security policies {name}: any, any, any, permit"))
    if not has(r"set system syslog host "):
        out.append(finding("no-remote-logging", "medium", "no remote log server is configured"))
    if not has(r"set system ntp server "):
        out.append(finding("no-time-source", "low", "no time server is configured; log times cannot be compared"))
    return out


def audit_iptables(text: str) -> list[dict]:
    out, table = [], ""
    for ln in text.splitlines():
        ln = ln.strip()
        if ln.startswith("*"):
            table = ln[1:]
        if table != "filter":
            continue
        m = re.match(r":(INPUT|FORWARD) ACCEPT", ln)
        if m:
            closing = re.search(rf"^-A {m.group(1)}(?: -m comment --comment (?:\"[^\"]*\"|\S+))? -j (DROP|REJECT)", text, re.M)
            if not closing:
                out.append(finding("default-policy-accept", "high", f"chain {m.group(1)} accepts what no rule matches"))
        m = re.match(r"-A (INPUT|FORWARD) (.*)-j ACCEPT", ln + " ")
        if not m:
            continue
        cond = m.group(2)
        plain = re.sub(r"-m comment --comment (\"[^\"]*\"|\S+)|-m (tcp|udp)\b", "", cond).strip()
        if not plain:
            out.append(finding("rule-allows-everything", "high", ln))
        src = re.search(r"-s (\S+)", cond)
        ports = re.search(r"--dports? (\S+)", cond)
        if m.group(1) == "INPUT" and ports and (not src or src.group(1) == "0.0.0.0/0") and "-i lo" not in cond \
                and MGMT_PORTS & set(re.split(r"[,:]", ports.group(1))):
            out.append(finding("management-open-to-all", "high", ln))
    return out


def collect(args):
    out, kinds = [], []
    for p in args.config:
        if not Path(p).is_file():
            raise InputError(f"file not found: {p}")
        text = windows_text(p)
        kind = _kind(text)
        if not kind:
            raise InputError(f"{p}: not recognised as IOS, Junos (set form) or iptables-save")
        kinds.append(kind)
        for f in {"ios": audit_ios, "junos": audit_junos, "iptables": audit_iptables}[kind](text):
            out.append({**f, "file": Path(p).name, "message": f"{Path(p).name}: {f['message']}"})
    return out, {"files": len(kinds), "kinds": sorted(set(kinds))}, []


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--config", action="append", required=True, help="configuration file (repeatable)")
    return run(argv, doc="Offline audit of network device configurations.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
