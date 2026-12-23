r"""[SAFETY: read-only] cme_log_triage — wave-7 OFFLINE triage of the output/
logs of SMB-execution family lateral-execution tools ("CrackMapExec" /
"netexec / nxc" — a console output format widely used in lateral
lateral; parser built from scratch, pure stdlib, no network).
DFIR value: authentication success lines, admin access markers, and
signs of credential dumping in the operator console.

Signals per artefact (all deterministic from the data):
  - cme-admin-access : admin marker ("Pwn3d!") on a successful auth line —
                       the credentials used have admin rights.
  - cme-auth-success : [+] successful authentication lines (domain\user:...).
  - cme-cred-dump    : dumping indicators (Dumped NTLM/LSA/SAM hashes,
                       NTDS.dit, drsuapi, --sam/--lsa/--ntds) — credentials
                       collected.
  - cme-smb-signing  : "SMB signing is disabled" findings — relay/intercept
                       context.
  - cme-lateral-hosts: >= --many different hosts accepted a success (default
                       3) — broad lateral movement.
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info. Output
in which EVERY line is a [-] failure -> 0 signals (zero-FP; failed
attempts are not counted as findings).

Fail-closed: text without any CME/nxc output context (host-port-SMB pattern /
bracket marker / tool name) -> exit 2; missing file ->
exit 2. Findings = LEAD (the log may come from a lab/course — confirm authorisation).

Usage:
  python tools/cme_log_triage.py --file cme.txt --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.cme-log-triage/1"

_RE_TOOL = re.compile(r"\b(?:crackmapexec|netexec|nxc)\b", re.I)
_RE_HOSTLINE = re.compile(
    r"(?:SMB|HTTP|SSH|WINRM|MSSQL|LDAP|FTP|RDP)\s+\d{1,3}(?:\.\d{1,3}){3}"
    r"\s+\d{2,5}\s+\S+", re.I)
_RE_BRACKET = re.compile(r"[\[\(][+\-\*x][\]\)]")
_RE_OK_MARK = re.compile(r"[\[\(][+\*x][\]\)]")  # success only ([-] = failure)
_RE_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_RE_CTX = re.compile(r"\b(?:crackmapexec|netexec|nxc)\b|"
                     r"(?:SMB|WINRM|HTTP)\s+\d{1,3}(?:\.\d{1,3}){3}\s+\d{2,5}",
                     re.I)

_RE_ADMIN = re.compile(r"Pwn3d!", re.I)
_RE_AUTH_OK = re.compile(
    r"[\[\(][+\*x][\]\)][^\r\n]{0,120}?"
    r"[A-Za-z0-9_.\-]+\\[A-Za-z0-9_$.\-]+:[^\s:]{1,60}")
_RE_DUMP = re.compile(
    r"Dumped\s+[^\r\n]{0,60}hashes|NTDS\.dit|drsuapi|"
    r"--sam\b|--lsa\b|--ntds\b|LSA\s+hashes|SAM\s+hashes", re.I)
_RE_SIGNING = re.compile(r"SMB signing (?:is )?disabled", re.I)


def triage_text(text: str, *, many: int = 3) -> dict:
    """Triage CME/nxc output -> result dict. Raises ValueError when there is no
    context."""
    if not (_RE_TOOL.search(text) or _RE_CTX.search(text) or
            (_RE_HOSTLINE.search(text) and _RE_BRACKET.search(text))):
        raise ValueError("text contains no lateral-execution output context "
                         "(CME/nxc) — not a target for this triage")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}

    admin_lines = [ln.strip() for ln in text.splitlines()
                   if _RE_ADMIN.search(ln)]
    ok_lines = _RE_AUTH_OK.findall(text)

    hosts_ok: "list[str]" = []
    for ln in text.splitlines():
        if _RE_OK_MARK.search(ln):
            hosts_ok.extend(_RE_IP.findall(ln))

    if admin_lines:
        signals.append("cme-admin-access")
        evidence["pwn3d"] = admin_lines[0][:160]
        evidence["pwn3d-count"] = str(len(admin_lines))
    if ok_lines:
        signals.append("cme-auth-success")
        evidence["auth-sample"] = ok_lines[0].strip()[:160]
        evidence["auth-count"] = str(len(ok_lines))

    m = _RE_DUMP.search(text)
    if m:
        signals.append("cme-cred-dump")
        evidence["dump"] = m.group(0)[:120]

    if _RE_SIGNING.search(text):
        signals.append("cme-smb-signing")
        evidence["signing"] = _RE_SIGNING.search(text).group(0)

    hosts_ok = sorted(set(hosts_ok))
    if len(hosts_ok) >= many:
        signals.append("cme-lateral-hosts")
        evidence["hosts-ok"] = ", ".join(hosts_ok[:10])[:200]
        evidence["hosts-count"] = str(len(hosts_ok))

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
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "lateral-execution-log", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "CME/nxc output may come from an authorised lab/course/red team — "
                "confirm authorisation; [-] (failure) lines are not counted as "
                "findings, only as context",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="console output / log of CME, netexec, nxc")
    ap.add_argument("--many", type=int, default=3,
                    help="cme-lateral-hosts threshold (default 3)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        result = triage_text(text, many=args.many)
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
