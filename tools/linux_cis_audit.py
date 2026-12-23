r"""[AUDIT: read-only] linux_cis_audit — OFFLINE audit of collected Linux
configuration files (sshd_config, sysctl, pwquality.conf, login.defs)
against checks derived from the CIS Benchmark (source class #0528).

Explicit neighbouring scopes: file integrity = aide_change_triage (#0626),
log integrity = log_chain_verify (#0656), Docker audit = docker_audit,
audit Kubernetes = k8s_podsec_audit/netpol_audit/psa_ns_audit, audit
AWS/GCP = aws_config_audit/gcp_*. This tool does NOT run SSH,
does NOT read remote hosts.

Input -> mechanism -> output:
  - Input   : --sshd FILE... (sshd_config), --sysctl FILE...
              (sysctl.conf / merged /etc/sysctl.d or a
              `sysctl -a`), --pwquality FILE... , --login-defs FILE...
              (at least one group; repeatable / several files).
  - Mechanism: line-based parser per format; comments are skipped;
              sshd = the FIRST value wins (OpenSSH semantics),
              sysctl = the LAST value wins (sysctl.d semantics),
              pwquality/login.defs = the last value; wrong values /
              absent parameters = findings (absent is NOT treated as clear —
              fail-closed, the message mentions the default).
  - Output  : findings {check, severity, object, field, message} +
              summary + notes; exit 1 when findings >= --fail-on
              (default medium), exit 2 when a file cannot be read or
              no file group was given.

Anti-FP: --allow-check NAME (repeatable), the filtered count is recorded.
Stdlib re/argparse/json. Zero network.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "linux_cis_audit/v1"
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

# ---------------------------------------------------------------- parser

def _read_kv(text: str, sep: str) -> "list[tuple[str, str, bool]]":
    """(key, value, commented) per effective line; # comments are carried
    as commented entries (for default notes)."""
    rows = []
    for raw in text.splitlines():
        line = raw.strip()
        commented = line.startswith("#")
        if commented:
            line = line.lstrip("#").strip()
        if not line or line.startswith("["):
            continue
        if sep == "space":
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts
        else:
            if sep not in line:
                continue
            key, _, val = line.partition(sep)
            key, val = key.strip(), val.strip()
        rows.append((key, val, commented))
    return rows


def _first_win(rows, key):
    for k, v, commented in rows:
        if commented:
            continue  # a commented directive = not active (absent)
        if k.lower() == key.lower():
            return v, commented
    return None, None


def _last_win(rows, key):
    found = None
    for k, v, commented in rows:
        if commented:
            continue
        if k.lower() == key.lower():
            found = (v, commented)
    return found or (None, None)


def _normalize_sysctl_key(key: str) -> str:
    return key.replace("/", ".").strip().lower()


def _read_files(paths: "list[Path]", findings, what: str) -> "list[str]":
    texts = []
    for p in paths:
        try:
            texts.append(p.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            findings.append({
                "check": "input-unreadable", "severity": "high",
                "object": str(p), "field": "-",
                "message": f"{what} unreadable: {exc}",
            })
    return texts


# ---------------------------------------------------------------- sshd

_SSHD_CHECKS = [
    # (param, (correct_values...), severity_wrong, severity_absent, message)
    ("PermitRootLogin", {"no"}, "high", "medium",
     "root login via SSH must be 'no' (internal reference: CIS 5.2); "
     "absent = OpenSSH default 'prohibit-password' — still allows "
     "root keys"),
    ("PasswordAuthentication", {"no"}, "high", "medium",
     "password authentication should be 'no' (keys only); absent = "
     "many distros default to 'yes'"),
    ("PermitEmptyPasswords", {"no"}, "high", "medium",
     "empty passwords must be 'no'; absent = OpenSSH default 'no' on "
     "modern releases, verify explicitly"),
    ("MaxAuthTries", None, "medium", "medium",
     "MaxAuthTries should be <= 4 (internal reference: CIS 5.2)"),
    ("LoginGraceTime", None, "medium", "medium",
     "LoginGraceTime should be <= 60 seconds"),
    ("MaxStartups", None, "medium", "low",
     "MaxStartups start:rate:full pattern, reference 10:30:60"),
    ("X11Forwarding", {"no"}, "medium", "low",
     "X11Forwarding should be 'no' on servers"),
    ("AllowTcpForwarding", {"no"}, "medium", "low",
     "AllowTcpForwarding should be 'no' when unused"),
    ("LogLevel", {"VERBOSE"}, "low", "low",
     "LogLevel should be VERBOSE so login processes are recorded"),
    ("ClientAliveInterval", None, "low", "low",
     "ClientAliveInterval 300 + CountMax 3 (source reference); 0 = unlimited "
     "idle"),
]


def audit_sshd(text: str, src: str, add) -> None:
    rows = _read_kv(text, "space")
    for param, good, sev_wrong, sev_absent, message in _SSHD_CHECKS:
        val, commented = _first_win(rows, param)
        field = f"{src}:{param}"
        if val is None:
            add(f"sshd-{param.lower().replace('_', '-')}", sev_absent,
                field, param, f"{param} not found (active) — "
                f"{message}")
            continue
        if good is not None:
            good_l = {g.lower() for g in good}
            if val.lower() not in good_l:
                add(f"sshd-{param.lower().replace('_', '-')}", sev_wrong,
                    field, f"{param} {val}", f"{param} = '{val}' — "
                    f"{message}")
            continue
        # numeric / pattern parameters
        if param == "MaxAuthTries":
            try:
                if int(val) > 4:
                    add("sshd-maxauthtries", "medium", field,
                        f"{param} {val}", f"MaxAuthTries = {val} > 4")
            except ValueError:
                add("sshd-maxauthtries", "medium", field,
                    f"{param} {val}", f"unparseable value: '{val}'")
        elif param == "LoginGraceTime":
            secs = 0 if val.lower() == "0" else _seconds(val)
            if secs is None or secs > 60:
                add("sshd-login-gracetime", "medium", field,
                    f"{param} {val}", f"LoginGraceTime = '{val}' — "
                    "must be <= 60s (0/unlimited = no limit)")
        elif param == "MaxStartups":
            start = val.split(":")[0]
            try:
                if int(start) > 10:
                    add("sshd-maxstartups", "medium", field,
                        f"{param} {val}",
                        f"start threshold {start} > 10")
            except ValueError:
                add("sshd-maxstartups", "medium", field,
                    f"{param} {val}", f"unparseable value: '{val}'")
        elif param == "ClientAliveInterval":
            try:
                if int(val) == 0:
                    add("sshd-clientalive", "low", field,
                        f"{param} {val}", "SSH keepalive disabled")
            except ValueError:
                add("sshd-clientalive", "low", field,
                    f"{param} {val}", f"unparseable value: '{val}'")
    if any(k.lower() == "include" for k, _, _ in rows):
        add("sshd-include-unaudited", "low", f"{src}:Include", "Include",
            "sshd_config contains an Include — the referenced files were not given "
            "to the tool; values there can override the checks here (first-wins "
            "per parameter in the merged file)")


def _seconds(val: str) -> "int | None":
    val = val.strip().lower()
    if val in ("none", "unlimited"):
        return None
    try:
        return int(val)
    except ValueError:
        table = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
        if val and val[-1] in table and val[:-1].isdigit():
            return int(val[:-1]) * table[val[-1]]
        return None


# ---------------------------------------------------------------- sysctl

_SYSCTL_EXPECT = {
    "net.ipv4.ip_forward": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.secure_redirects": "0",
    "net.ipv4.conf.default.secure_redirects": "0",
    "net.ipv4.conf.all.log_martians": "1",
    "net.ipv4.conf.default.log_martians": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv4.icmp_ignore_bogus_error_responses": "1",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.default.rp_filter": "1",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv6.conf.all.accept_ra": "0",
    "net.ipv6.conf.default.accept_ra": "0",
}


def audit_sysctl(text: str, src: str, add) -> None:
    rows = _read_kv(text, "=")
    values: "dict[str, str]" = {}
    for k, v, commented in rows:
        if commented:
            continue
        values[_normalize_sysctl_key(k)] = v
    for key, expected in _SYSCTL_EXPECT.items():
        val = values.get(key)
        field = f"{src}:{key}"
        if val is None:
            add("sysctl-param", "medium", field, key,
                f"{key} not found (should be {expected}) — make sure "
                "the export/files given cover this parameter")
        elif val != expected:
            add("sysctl-param", "medium", field, f"{key}={val}",
                f"{key} = {val}, should be {expected}")


# ------------------------------------------------------------ pwquality

def audit_pwquality(text: str, src: str, add) -> None:
    rows = _read_kv(text, "=")
    val, _ = _last_win(rows, "minlen")
    field = f"{src}:minlen"
    if val is None:
        add("pwq-minlen", "medium", field, "minlen",
            "minlen not found — reference >= 14 (internal reference: CIS 5.3)")
    else:
        try:
            if int(val) < 14:
                add("pwq-minlen", "medium", field, f"minlen={val}",
                    f"minlen = {val} < 14")
        except ValueError:
            add("pwq-minlen", "medium", field, f"minlen={val}",
                f"unparseable value: '{val}'")
    for cls in ("dcredit", "ucredit", "ocredit", "lcredit"):
        val, _ = _last_win(rows, cls)
        field = f"{src}:{cls}"
        if val is None or val.strip() != "-1":
            add("pwq-class-credit", "low", field,
                cls + (f"={val}" if val else ""),
                f"{cls} should be -1 (character class required); "
                f"current value: {val or 'absent'}")


# ----------------------------------------------------------- login.defs

def audit_login_defs(text: str, src: str, add) -> None:
    rows = _read_kv(text, "space")
    val, _ = _last_win(rows, "PASS_MAX_DAYS")
    if val is None or not val.isdigit() or int(val) > 365:
        add("ldefs-pass-max-days", "medium", f"{src}:PASS_MAX_DAYS",
            f"PASS_MAX_DAYS={val or 'absent'}",
            "PASS_MAX_DAYS <= 365 (source reference); absent = depends on the "
            "distro")
    val, _ = _last_win(rows, "PASS_MIN_DAYS")
    if val is None or not val.isdigit() or int(val) < 1:
        add("ldefs-pass-min-days", "low", f"{src}:PASS_MIN_DAYS",
            f"PASS_MIN_DAYS={val or 'absent'}",
            "PASS_MIN_DAYS >= 1 prevents instant rotation")
    val, _ = _last_win(rows, "PASS_WARN_AGE")
    if val is None or not val.isdigit() or int(val) < 7:
        add("ldefs-pass-warn-age", "low", f"{src}:PASS_WARN_AGE",
            f"PASS_WARN_AGE={val or 'absent'}",
            "PASS_WARN_AGE >= 7 days")
    val, _ = _last_win(rows, "ENCRYPT_METHOD")
    if val is None:
        add("ldefs-encrypt-method", "low", f"{src}:ENCRYPT_METHOD",
            "ENCRYPT_METHOD=absent",
            "explicit ENCRYPT_METHOD (SHA512/YESCRYPT)")
    elif val.upper() not in ("SHA512", "YESCRYPT"):
        add("ldefs-encrypt-method", "medium",
            f"{src}:ENCRYPT_METHOD", f"ENCRYPT_METHOD={val}",
            f"ENCRYPT_METHOD = '{val}' is weak — use SHA512/YESCRYPT")


# ---------------------------------------------------------------- main

def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sshd", nargs="*", type=Path, default=[],
                    metavar="FILE", help="sshd_config (may be several)")
    ap.add_argument("--sysctl", nargs="*", type=Path, default=[],
                    metavar="FILE",
                    help="sysctl.conf / merged sysctl.d / sysctl -a dump")
    ap.add_argument("--pwquality", nargs="*", type=Path, default=[],
                    metavar="FILE", help="pwquality.conf")
    ap.add_argument("--login-defs", nargs="*", type=Path, default=[],
                    metavar="FILE", help="login.defs")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, default="medium")
    ap.add_argument("--allow-check", action="append", default=[],
                    metavar="NAME")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    if not (args.sshd or args.sysctl or args.pwquality
            or args.login_defs):
        print(json.dumps({
            "schema": SCHEMA,
            "error": "give at least one file group "
                     "(--sshd/--sysctl/--pwquality/--login-defs) — "
                     "fail-closed",
        }), file=sys.stderr)
        return 2

    allowed = set(args.allow_check)
    findings: "list[dict]" = []

    def add(check, severity, obj, field, message):
        if check in allowed:
            return
        findings.append({"check": check, "severity": severity,
                         "object": obj, "field": field,
                         "message": message})

    grouped = [("sshd", args.sshd, audit_sshd),
               ("sysctl", args.sysctl, audit_sysctl),
               ("pwquality", args.pwquality, audit_pwquality),
               ("login.defs", args.login_defs, audit_login_defs)]
    files_total = 0
    for label, paths, fn in grouped:
        texts = _read_files(paths, findings, label)
        files_total += len(texts)
        for p, text in zip(paths, texts):
            fn(text, p.name, add)

    threshold = SEVERITY_ORDER[args.fail_on]
    hit = any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold
              for f in findings)
    notes = [
        "static audit over COLLECTED files — not a live host result; "
        "valid only while the files are still the ones the host uses",
        "sshd: the FIRST value per parameter wins (OpenSSH "
        "semantics); sysctl: the LAST value wins (sysctl.d semantics)",
        "absent parameters always become findings (fail-closed) — never "
        "assumed to be 'already safe by default'",
        "sshd_config Match blocks are not parsed separately — directives inside "
        "Match are treated as applying globally; check manually when the host "
        "uses Match",
        "live remediation (systemctl/sed/sysctl -w) = outside the tool — the "
        "source skill holds that runbook",
    ]
    if allowed:
        notes.append(f"check filtered: {', '.join(sorted(allowed))}")
    report = {
        "schema": SCHEMA,
        "summary": {
            "files_read": files_total,
            "findings": len(findings),
            "by_severity": {
                sev: sum(1 for f in findings if f["severity"] == sev)
                for sev in ("high", "medium", "low")
            },
        },
        "findings": sorted(
            findings,
            key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                           f["object"], f["check"]),
        ),
        "notes": notes,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
