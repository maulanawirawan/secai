"""[SAFETY: read-only] zeek_lateral_scan — OFFLINE triage of Zeek logs (TSV
or JSON) for signs of lateral movement: SMB admin share access
(C$/ADMIN$/IPC$), SMB 445 spread between internal hosts, remote service DCE/RPC
operations (svcctl/atsvc), NTLM spray (one account -> many hosts),
and file writes to admin shares.

Scope split with other secai tools (anti-duplication):
  - Beaconing/DNS connectivity from Zeek logs -> tools/zeek_beacon_scan
    (B13) + dns_log_triage (B07); here only lateral (SMB/DCE-RPC/
    NTLM).
  - Windows authentication logs 4624/4625/7045 -> tools/win_auth_triage +
    win_logon_triage.

Input -> mechanism -> output:
  - Input : a Zeek directory (--dir, default standard Zeek file names:
            conn.log, smb_mapping.log, smb_files.log, dce_rpc.log,
            ntlm.log) or explicit file paths per log. The format per file
            is detected automatically: TSV with a `#fields` header, or JSONL
            (one object per line; nested `id.orig_h` fields are supported).
  - Mechanism: aggregation per host/account -> deterministic threshold checks.
  - Output: findings {check, severity, src, detail} + stats + notes (deterministic
            JSON). ALL findings = network LEADs.

Checks (thresholds are echoed in meta):
  admin-share-access (high)  : smb_mapping paths ending in C$/ADMIN$/IPC$
                               — >= --share-hosts unique destination hosts per
                               source host (PsExec T1021.002).
  smb-spread         (high)  : conn resp_p=445 — >= --smb-hosts host
                               unique destination hosts per source host.
  dce-remote-service (high)  : dce_rpc endpoint/operation svcctl/
                               atsvc/ITaskSchedulerService (remote service
                               / task creation).
  dce-wmi            (medium) : dce_rpc endpoint/operation wbem
                               (IWbemServices, T1047) — aggregated per
                               source.
  ntlm-spray         (high)  : ntlm.log one username -> >= --ntlm-hosts
                               unique destination hosts (cred spraying,
                               CrackMapExec-pattern).
  ntlm-fail-burst    (medium): ntlm.log success=F >= --ntlm-fails per
                               source host.
  smb-file-write     (high)  : smb_files FILE_WRITE actions to admin
                               admin share.

Fail-closed: --dir without recognised Zeek logs -> exit 2; recognised log
files with ZERO parsed lines are recorded explicitly in notes.
Logs that are not available (e.g. ntlm.log not exported) = a note that checks
were skipped — never concluded as "clean" from a missing log.

Exit: 0 done (findings still exit 0); 2 input error.

Usage:
  python tools/zeek_lateral_scan.py --dir /opt/zeek/logs/current
  python tools/zeek_lateral_scan.py --dir logs/ --smb-hosts 10
  python tools/zeek_lateral_scan.py --conn conn.log --ntlm ntlm.log
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

SCHEMA = "secai.zeek-lateral-scan/1"
MAX_FILE_BYTES = 64 * 1024 * 1024

ADMIN_SHARE_RE = re.compile(r"(?i)(c\$|admin\$|ipc\$)\s*$")
DCE_SERVICE_RE = re.compile(r"(?i)(svcctl|atsvc|itaskschedulerservice)")
DCE_WMI_RE = re.compile(r"(?i)wbem")
LOG_NAMES = ("conn", "smb_mapping", "smb_files", "dce_rpc", "ntlm")


def _get(rec: dict, field: str) -> str:
    """Take a Zeek field; supports flat 'id.orig_h' and nested id.orig_h."""
    if field in rec:
        v = rec[field]
    else:
        v = rec
        for part in field.split("."):
            if not isinstance(v, dict) or part not in v:
                return ""
            v = v[part]
    if isinstance(v, dict):
        return ""
    return str(v) if v is not None else ""


def _unset(val: str) -> str:
    return "" if val in ("-", "", "(empty)") else val


def load_zeek(path: Path, fields_wanted: "list[str]") \
        -> "tuple[list[dict], int]":
    """Read one Zeek log (TSV #fields / JSONL) -> (records, broken
    lines). Only the requested fields are taken."""
    recs: list[dict] = []
    bad = 0
    fmt_tsv = False
    cols: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace") \
            .splitlines():
        line = line.rstrip("\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#fields"):
                cols = line.split("\t")[1:]
                fmt_tsv = True
            continue
        if line.lstrip().startswith("{"):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            recs.append({f: _get(rec, f) for f in fields_wanted})
        elif fmt_tsv and cols:
            parts = line.split("\t")
            if len(parts) < len(cols):
                bad += 1
                continue
            recs.append(dict(zip(cols, parts)))
        # TSV lines before the #fields header -> ignored (Zeek
        # always writes the header first)
    return recs, bad


def _load_optional(path: Path | None, fields: "list[str]",
                   label: str, present: dict, notes: "list[str]") \
        -> "list[dict]":
    if path is None or not path.is_file():
        notes.append(f"{label} not available — checks that need {label} "
                     "are skipped (a missing log is not proof of clean)")
        return []
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"{label} exceeds {MAX_FILE_BYTES} bytes")
        recs, bad = load_zeek(path, fields)
    except ValueError as exc:
        raise
    present[label] = len(recs)
    if bad:
        notes.append(f"{label}: {bad} broken lines not analysed")
    if not recs:
        notes.append(f"{label}: zero lines parsed")
    return recs


def triage(data: "dict[str, list[dict]]", *, share_hosts: int,
           smb_hosts: int, ntlm_hosts: int, ntlm_fails: int) -> dict:
    notes: "list[str]" = []
    findings: "list[dict]" = []

    # admin-share-access (smb_mapping)
    share_by_src: "dict[str, set[str]]" = defaultdict(set)
    for r in data.get("smb_mapping", []):
        if ADMIN_SHARE_RE.search(r.get("path", "")):
            share_by_src[_unset(r.get("id.orig_h"))].add(
                _unset(r.get("id.resp_h")))
    for src in sorted(share_by_src):
        n = len(share_by_src[src])
        if src and n >= share_hosts:
            findings.append({
                "check": "admin-share-access", "severity": "high",
                "src": src,
                "detail": f"{n} destination hosts with admin share access "
                          f"(C$/ADMIN$/IPC$, >= {share_hosts}) — "
                          "PsExec/lateral SMB (T1021.002)",
                "unique_hosts": n,
            })

    # smb-spread (conn 445)
    smb_by_src: "dict[str, set[str]]" = defaultdict(set)
    for r in data.get("conn", []):
        if r.get("id.resp_p") == "445":
            src, dst = _unset(r.get("id.orig_h")), _unset(r.get("id.resp_h"))
            if src and dst:
                smb_by_src[src].add(dst)
    for src in sorted(smb_by_src):
        n = len(smb_by_src[src])
        if n >= smb_hosts:
            findings.append({
                "check": "smb-spread", "severity": "high",
                "src": src,
                "detail": f"{n} destination hosts on port 445 from one source "
                          f"(>= {smb_hosts}) — SMB spread/lateral scan",
                "unique_hosts": n,
            })

    # dce-remote-service + dce-wmi
    dce_svc: "dict[tuple[str, str], set[str]]" = defaultdict(set)
    dce_wmi: "dict[str, set[str]]" = defaultdict(set)
    for r in data.get("dce_rpc", []):
        ep = r.get("endpoint", "")
        op = r.get("operation", "")
        blob = f"{ep} {op}"
        src, dst = _unset(r.get("id.orig_h")), _unset(r.get("id.resp_h"))
        if DCE_SERVICE_RE.search(blob):
            dce_svc[(src, dst)].add(f"{ep}/{op}")
        elif DCE_WMI_RE.search(blob) and src:
            dce_wmi[src].add(dst)
    for (src, dst), ops in sorted(dce_svc.items()):
        findings.append({
            "check": "dce-remote-service", "severity": "high",
            "src": src,
            "detail": f"remote DCE/RPC service/task to {dst}: "
                      f"{', '.join(sorted(ops))[:100]} (T1569.002/"
                      "T1053.005)",
        })
    for src in sorted(dce_wmi):
        if len(dce_wmi[src]) >= 2:
            findings.append({
                "check": "dce-wmi", "severity": "medium",
                "src": src,
                "detail": f"DCE/RPC WMI (wbem) to {len(dce_wmi[src])} "
                          "hosts — remote WMI execution candidate (T1047)",
            })

    # ntlm-spray + fail-burst
    ntlm_by_user: "dict[str, set[str]]" = defaultdict(set)
    ntlm_fails_by_src: "dict[str, int]" = defaultdict(int)
    for r in data.get("ntlm", []):
        src, dst = _unset(r.get("id.orig_h")), _unset(r.get("id.resp_h"))
        user = _unset(r.get("username", "") or
                      r.get("account", ""))
        if r.get("success", "").upper() == "F":
            if src:
                ntlm_fails_by_src[src] += 1
        if user and dst:
            ntlm_by_user[user.lower()].add(dst)
    for user in sorted(ntlm_by_user):
        n = len(ntlm_by_user[user])
        if n >= ntlm_hosts:
            findings.append({
                "check": "ntlm-spray", "severity": "high",
                "src": user,
                "detail": f"account '{user}' authenticated via NTLM to {n} unique "
                          f"hosts (>= {ntlm_hosts}) — credential spray "
                          "candidate",
                "unique_hosts": n,
            })
    for src in sorted(ntlm_fails_by_src):
        n = ntlm_fails_by_src[src]
        if n >= ntlm_fails:
            findings.append({
                "check": "ntlm-fail-burst", "severity": "medium",
                "src": src,
                "detail": f"{n} failed NTLM authentications from one source "
                          f"(>= {ntlm_fails}) — brute/cred-testing "
                          "candidate",
            })

    # smb-file-write to admin shares
    for r in data.get("smb_files", []):
        if "file_write" in r.get("action", "").lower() and \
                ADMIN_SHARE_RE.search(r.get("path", "")):
            findings.append({
                "check": "smb-file-write", "severity": "high",
                "src": _unset(r.get("id.orig_h")),
                "detail": f"file '{r.get('name', '?')}' written to admin "
                          f"share {r.get('path', '')} on "
                          f"{_unset(r.get('id.resp_h'))} — staging/"
                          "payload placement",
            })

    order = {"high": 0, "medium": 1, "info": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["check"],
                                 f["src"]))
    return {
        "schema": SCHEMA,
        "stats": {f"parsed_{k}": len(v) for k, v in
                  sorted(data.items())},
        "notes": notes,
        "thresholds": {"share_hosts": share_hosts,
                       "smb_hosts": smb_hosts,
                       "ntlm_hosts": ntlm_hosts,
                       "ntlm_fails": ntlm_fails},
        "findings": findings,
        "verdict": ("INDICATORS_FOUND" if findings
                    else "CLEAN_NO_LATERAL_LEAD"),
    }


def _resolve(dirp: Path | None, overrides: dict) -> "dict[str, Path | None]":
    base = {name: (Path(overrides[name]) if overrides.get(name) else
                   (dirp / f"{name}.log" if dirp else None))
            for name in LOG_NAMES}
    return base


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline Zeek log triage for lateral movement "
                    "(SMB/DCE-RPC/NTLM) — LEAD.")
    ap.add_argument("--dir", help="Zeek log directory (conn.log etc.)")
    ap.add_argument("--conn", help="explicit conn.log path")
    ap.add_argument("--smb-mapping", help="explicit smb_mapping.log path")
    ap.add_argument("--smb-files", help="explicit smb_files.log path")
    ap.add_argument("--dce-rpc", help="explicit dce_rpc.log path")
    ap.add_argument("--ntlm", help="explicit ntlm.log path")
    ap.add_argument("--share-hosts", type=int, default=3,
                    help="min destination hosts for admin-share-access "
                         "(default 3)")
    ap.add_argument("--smb-hosts", type=int, default=10,
                    help="min destination hosts for smb-spread (default 10)")
    ap.add_argument("--ntlm-hosts", type=int, default=3,
                    help="min unique hosts per account for ntlm-spray "
                         "(default 3)")
    ap.add_argument("--ntlm-fails", type=int, default=10,
                    help="min failed NTLM per source (default 10)")
    ap.add_argument("--out", help="write JSON to a file (in addition to stdout)")
    args = ap.parse_args(argv)

    overrides = {"conn": args.conn,
                 "smb_mapping": getattr(args, "smb_mapping"),
                 "smb_files": getattr(args, "smb_files"),
                 "dce_rpc": getattr(args, "dce_rpc"),
                 "ntlm": args.ntlm}
    dirp = Path(args.dir) if args.dir else None
    if dirp is not None and not dirp.is_dir():
        print(f"[zeek-lateral-scan] input error: not a directory: {dirp}",
              file=sys.stderr)
        return 2
    if dirp is None and not any(overrides.values()):
        print("[zeek-lateral-scan] input error: --dir or at least one "
              "log path is required", file=sys.stderr)
        return 2

    notes: "list[str]" = []
    present: "dict[str, int]" = {}
    fields = {
        "conn": ["ts", "id.orig_h", "id.resp_h", "id.resp_p"],
        "smb_mapping": ["ts", "id.orig_h", "id.resp_h", "path"],
        "smb_files": ["ts", "id.orig_h", "id.resp_h", "path", "name",
                      "action"],
        "dce_rpc": ["ts", "id.orig_h", "id.resp_h", "endpoint",
                    "operation"],
        "ntlm": ["ts", "id.orig_h", "id.resp_h", "username", "success"],
    }
    data: "dict[str, list[dict]]" = {}
    parsed_files = 0
    try:
        for name in LOG_NAMES:
            recs = _load_optional(_resolve(dirp, overrides)[name],
                                  fields[name], f"{name}.log", present,
                                  notes)
            if recs or present.get(f"{name}.log"):
                parsed_files += 1
            data[name] = recs
        if parsed_files == 0:
            raise ValueError("no recognised Zeek logs "
                             "(conn/smb_mapping/smb_files/dce_rpc/ntlm) "
                             "— not a Zeek export?")
    except ValueError as exc:
        print(f"[zeek-lateral-scan] input error: {exc}", file=sys.stderr)
        return 2

    result = triage(data, share_hosts=args.share_hosts,
                    smb_hosts=args.smb_hosts, ntlm_hosts=args.ntlm_hosts,
                    ntlm_fails=args.ntlm_fails)
    result["notes"] = notes + result["notes"]  # parser notes first
    result["stats"]["files_parsed"] = parsed_files
    rendered = json.dumps(result, ensure_ascii=False, indent=2,
                          sort_keys=True)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
