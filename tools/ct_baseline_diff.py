"""[AUDIT: read-only] ct_baseline_diff — Certificate
Transparency baseline diff -> alerts on suspicious certificate issuance.

Alert rules (zero-FP — explicit forms only, no guessing heuristics):
  unauthorized-ca   the issuer does NOT contain any CA allowlist item
                    (critical). Only active when --ca-allowlist is given;
                    without an allowlist, unknown issuers are NOT treated as
                    guilty (fail-closed towards minimal findings).
  new-wildcard      a wildcard name (*.sub.domain) of a monitored domain
                    not yet in the baseline (high).
  new-subdomain     a non-wildcard name under a monitored domain that is
                    not yet in the baseline (high).
  typosquat-cert    the certificate's registrable domain matches a permutation of
                    a monitored domain (omission/transposition/keyboard-
                    adjacent/insertion/bitsquatting/homoglyph) —
                    critical. Needs --typosquat (off by default).
  short-lived       validity < 24 hours (medium; configurable with
                    --max-lifetime-hours) — a sign of short-lived phishing
                    infrastructure.
  expiring-soon     certificates (baseline or current, once per
                    identity) expiring <= --expiring-days days from
                    --now (low).

Monitored domains = the union of --domain (repeatable) and "domains" in the
baseline file. A name belongs to a domain <=> exactly equal or ending in "." + domain.

Fail-closed:
  - missing file / invalid JSON                    -> exit 2
  - a file without a single valid record           -> exit 2
  - broken records (no name, broken dates)         -> counted in
    meta.malformed_*, NEVER treated as clean
  - no monitored domain -> domain-based rules are skipped and
    recorded in meta.rules_skipped (no silent findings)
  - deterministic output: findings sorted (severity, code, name, serial)

Usage:
  python tools/ct_baseline_diff.py --baseline base.json --current now.json \
      --domain example.com --ca-allowlist cas.txt --now 2026-11-08T00:00:00Z
  python tools/ct_baseline_diff.py --baseline base.json --current now.json \
      --domain example.go.id --typosquat --fail-on high --out diff.json
Exit: 0 done; 1 findings >= --fail-on; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = "secai.ct-baseline-diff/1"
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_PERMUTATIONS = 600

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

HOMOGLYPH = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4",
             "s": "5", "t": "7", "g": "9", "b": "8"}
KB_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")


# ------------------------------------------------------------ time
def parse_ts(value: str) -> datetime:
    """Loose ISO-8601 parsing (Z / naive / date-only) -> UTC aware."""
    s = value.strip()
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    if "T" not in s and " " not in s and len(s) == 10:
        s += "T00:00:00+00:00"
    elif "+" not in s[10:] and "-" not in s[10:]:
        s += "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# ------------------------------------------------------------ record
@dataclass(frozen=True)
class Cert:
    serial: str | None
    cn: str
    names: tuple[str, ...]
    issuer: str | None
    nb: datetime | None
    na: datetime | None
    identity: tuple


def _first(obj: dict, *keys: str):
    for k in keys:
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def normalize_record(obj: object) -> Cert:
    """crt.sh/certspotter-ish record -> Cert. Raises ValueError when broken."""
    if not isinstance(obj, dict):
        raise ValueError("record is not an object")
    names: list[str] = []
    sans = obj.get("sans") or obj.get("dns_names")
    if isinstance(sans, list):
        names.extend(str(x).strip().lower().rstrip(".")
                     for x in sans if str(x).strip())
    nv = obj.get("name_value")
    if isinstance(nv, str):
        names.extend(p.strip().lower().rstrip(".") for p in nv.splitlines()
                     if p.strip())
    cn = (_first(obj, "common_name", "cn") or "").lower().rstrip(".")
    if cn and cn not in names:
        names.insert(0, cn)
    if not names:
        raise ValueError("record without names (CN/SAN empty)")
    nb_s = _first(obj, "not_before")
    na_s = _first(obj, "not_after")
    try:
        nb = parse_ts(nb_s) if nb_s else None
        na = parse_ts(na_s) if na_s else None
    except (ValueError, TypeError) as exc:
        raise ValueError(f"dates could not be parsed: {exc}") from exc
    serial = _first(obj, "serial_number", "serial")
    issuer = _first(obj, "issuer_name", "issuer", "issuer_o")
    identity = (("serial", serial) if serial
                else ("noserial", cn, issuer, nb_s))
    return Cert(serial=serial, cn=cn or names[0],
                names=tuple(dict.fromkeys(names)), issuer=issuer,
                nb=nb, na=na, identity=identity)


def load_records(path: Path) -> tuple[list[Cert], int]:
    """Read a JSON record file; returns (valid, malformed). Fail-closed."""
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"{path} exceeds {MAX_FILE_BYTES} bytes")
    data = json.loads(raw.decode("utf-8"))
    if isinstance(data, dict):
        data = (data.get("certificates") or data.get("records")
                or data.get("results"))
        if data is None:
            raise ValueError(f"{path}: JSON object without 'certificates'/'records'")
    if not isinstance(data, list):
        raise ValueError(f"{path}: not a list of records")
    ok: list[Cert] = []
    bad = 0
    for item in data:
        try:
            ok.append(normalize_record(item))
        except ValueError:
            bad += 1
    if not ok:
        raise ValueError(f"{path}: no valid records "
                         f"({bad} malformed) — fail-closed")
    return ok, bad


# ------------------------------------------------------------ domain
def under_domain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def registrable_of(name: str) -> str:
    labels = name.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


def _kb_adjacent(ch: str) -> list[str]:
    for row in KB_ROWS:
        if ch in row:
            i = row.index(ch)
            out = []
            if i > 0:
                out.append(row[i - 1])
            if i < len(row) - 1:
                out.append(row[i + 1])
            return out
    return []


def generate_permutations(domain: str, cap: int = MAX_PERMUTATIONS
                          ) -> list[str]:
    """Typosquat permutations of the domain name part (before the first TLD).

    Categories (following the taxonomy of source #0271): omission, transposition,
    keyboard-adjacent replacement & insertion, bitsquatting, homoglyph.
    Deterministic: results are sorted; the original is not included; capped.
    """
    name, _, tld = domain.partition(".")
    suffix = "." + tld if tld else ""
    seen: set[str] = {domain}

    def add(newname: str) -> None:
        cand = newname + suffix
        if cand not in seen:
            seen.add(cand)

    for i in range(len(name)):                       # omission
        add(name[:i] + name[i + 1:])
    for i in range(len(name) - 1):                   # transposition
        add(name[:i] + name[i + 1] + name[i] + name[i + 2:])
    for i, ch in enumerate(name):                    # replacement + homoglyph
        for nb in _kb_adjacent(ch):
            add(name[:i] + nb + name[i + 1:])
        hg = HOMOGLYPH.get(ch)
        if hg and hg != ch:
            add(name[:i] + hg + name[i + 1:])
    for i, ch in enumerate(name):                    # insertion
        for nb in _kb_adjacent(ch) + ["-"]:
            add(name[:i] + nb + ch + name[i + 1:])
            add(name[:i] + ch + nb + name[i + 1:])
    for i, ch in enumerate(name):                    # bitsquatting
        for bit in range(8):
            flipped = chr(ord(ch) ^ (1 << bit))
            if flipped.isascii() and (flipped.isalnum() or flipped == "-"):
                add(name[:i] + flipped + name[i + 1:])
    seen.discard(domain)
    return sorted(seen)[:cap]


# ------------------------------------------------------------ allowlist
def load_allowlist(path: Path) -> set[str]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError(f"{path}: an allowlist JSON must be a list")
        items = [str(x) for x in data]
    else:
        items = raw.splitlines()
    return {x.strip().lower() for x in items if x.strip()}


def ca_authorized(issuer: str, allowlist: set[str]) -> bool:
    """Authorized <=> any allowlist item is a substring of the issuer.

    The match direction is deliberately loose (issuer 'DigiCert TLS RSA' passes via
    the item 'digicert') — the wrong side = HIDING an alert, not
    creating a false alert.
    """
    low = issuer.lower()
    return any(item in low for item in allowlist)


# ------------------------------------------------------------ engine
def _f(code: str, severity: str, cert: Cert, name: str, detail: str
       ) -> dict:
    return {"code": code, "severity": severity, "name": name,
            "serial": cert.serial, "issuer": cert.issuer, "detail": detail}


def diff_ct(baseline: list[Cert], current: list[Cert], *,
            domains: set[str], allowlist: set[str] | None,
            now: datetime, max_lifetime_hours: float = 24.0,
            expiring_days: int = 30, typosquat: bool = False,
            max_permutations: int = MAX_PERMUTATIONS) -> dict:
    baseline_names: set[str] = set()
    seen_identity: set[tuple] = set()
    for c in baseline:
        baseline_names.update(c.names)
        seen_identity.add(c.identity)

    findings: list[dict] = []
    seen_findings: set[tuple] = set()
    rules_skipped: list[str] = []

    permuts: set[str] = set()
    if typosquat and domains:
        for d in sorted(domains):
            permuts.update(generate_permutations(d, max_permutations))
        permuts = {p for p in permuts
                   if not any(under_domain(p, d) for d in domains)}
    elif typosquat and not domains:
        rules_skipped.append("typosquat-cert (no monitored domain)")

    monitored = bool(domains)
    if not monitored:
        rules_skipped.extend(["new-subdomain (no monitored domain)",
                              "new-wildcard (no monitored domain)",
                              "typosquat-cert (no monitored domain)"])

    def emit(finding: dict) -> None:
        key = (finding["code"], finding["name"], finding["serial"],
               finding["issuer"])
        if key not in seen_findings:
            seen_findings.add(key)
            findings.append(finding)

    for c in current:
        if allowlist is not None and c.issuer and \
                not ca_authorized(c.issuer, allowlist):
            emit(_f("unauthorized-ca", "critical", c, c.cn,
                    f"issuer '{c.issuer}' is not in the CA allowlist"))
        for name in c.names:
            reg = registrable_of(name)
            if typosquat and permuts and reg in permuts and \
                    not any(under_domain(reg, d) for d in domains):
                emit(_f("typosquat-cert", "critical", c, name,
                        f"registrable domain '{reg}' matches a permutation of "
                        "a monitored domain"))
                continue
            if not monitored:
                continue
            hosts = [d for d in domains if under_domain(name, d)]
            if not hosts:
                continue
            if name.startswith("*."):
                if name not in baseline_names:
                    emit(_f("new-wildcard", "high", c, name,
                            "new wildcard — not in the baseline"))
            elif name not in baseline_names:
                emit(_f("new-subdomain", "high", c, name,
                        "new name under a monitored domain — not "
                        "in the baseline"))
        if c.nb and c.na:
            lifetime_h = (c.na - c.nb).total_seconds() / 3600.0
            if 0 < lifetime_h < max_lifetime_hours:
                emit(_f("short-lived", "medium", c, c.cn,
                        f"validity {lifetime_h:.1f} hours "
                        f"(< {max_lifetime_hours:g} hours)"))

    # expiring-soon: baseline + current, once per identity
    cur_ids = {c.identity for c in current}
    for c in current + [x for x in baseline
                        if x.identity not in cur_ids]:
        if c.na and c.na > now and \
                (c.na - now) <= timedelta(days=expiring_days):
            emit(_f("expiring-soon", "low", c, c.cn,
                    f"expires in {(c.na - now).days} days "
                    f"(<= {expiring_days} days)"))

    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["code"],
                                 f["name"], f["serial"] or ""))
    by_sev: dict[str, int] = {}
    by_code: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_code[f["code"]] = by_code.get(f["code"], 0) + 1
    return {
        "schema": SCHEMA,
        "monitored_domains": sorted(domains),
        "meta": {
            "baseline_certs": len(baseline),
            "current_certs": len(current),
            "now": now.isoformat().replace("+00:00", "Z"),
            "ca_allowlist": bool(allowlist),
            "typosquat": bool(permuts) if typosquat else False,
            "rules_skipped": rules_skipped,
        },
        "summary": {"findings_total": len(findings),
                    "by_severity": dict(sorted(by_sev.items(),
                                               key=lambda kv: SEV_ORDER[kv[0]])),
                    "by_code": dict(sorted(by_code.items()))},
        "findings": findings,
    }


# ------------------------------------------------------------ CLI
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="ct_baseline_diff — CT log baseline diff -> "
                    "certificate issuance alerts (offline, zero network).")
    ap.add_argument("--baseline", required=True,
                    help="baseline CT record JSON (previous)")
    ap.add_argument("--current", required=True,
                    help="current CT record JSON")
    ap.add_argument("--domain", action="append", default=[],
                    help="monitored domain (repeatable)")
    ap.add_argument("--ca-allowlist",
                    help="CA allowlist file (.json list or one per line)")
    ap.add_argument("--now",
                    help="ISO-8601 reference time (default: now UTC)")
    ap.add_argument("--max-lifetime-hours", type=float, default=24.0)
    ap.add_argument("--expiring-days", type=int, default=30)
    ap.add_argument("--typosquat", action="store_true",
                    help="enable the typosquat-cert rule")
    ap.add_argument("--max-permutations", type=int, default=MAX_PERMUTATIONS)
    ap.add_argument("--fail-on", choices=("critical", "high", "any"))
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    for label, name in (("baseline", args.baseline), ("current", args.current)):
        if not Path(name).exists():
            print(f"[ct-baseline-diff] {label} file not found: {name}",
                  file=sys.stderr)
            return 2
    try:
        base, bad_b = load_records(Path(args.baseline))
        cur, bad_c = load_records(Path(args.current))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ct-baseline-diff] failed: {exc}", file=sys.stderr)
        return 2

    allowlist: set[str] | None = None
    if args.ca_allowlist:
        if not Path(args.ca_allowlist).exists():
            print("[ct-baseline-diff] allowlist not found: "
                  f"{args.ca_allowlist}", file=sys.stderr)
            return 2
        try:
            allowlist = load_allowlist(Path(args.ca_allowlist))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"[ct-baseline-diff] corrupt allowlist: {exc}",
                  file=sys.stderr)
            return 2
        if not allowlist:
            print("[ct-baseline-diff] empty allowlist — fail-closed",
                  file=sys.stderr)
            return 2

    if args.now:
        try:
            now = parse_ts(args.now)
        except (ValueError, TypeError) as exc:
            print(f"[ct-baseline-diff] invalid --now: {exc}",
                  file=sys.stderr)
            return 2
    else:
        now = datetime.now(timezone.utc)

    domains = {d.strip().lower().rstrip(".") for d in args.domain if d.strip()}
    for d in domains:
        if "." not in d:
            print(f"[ct-baseline-diff] domain without a TLD: {d}",
                  file=sys.stderr)
            return 2

    result = diff_ct(
        base, cur, domains=domains, allowlist=allowlist, now=now,
        max_lifetime_hours=args.max_lifetime_hours,
        expiring_days=args.expiring_days, typosquat=args.typosquat,
        max_permutations=max(1, args.max_permutations))
    result["meta"]["malformed_baseline"] = bad_b
    result["meta"]["malformed_current"] = bad_c

    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    s = result["summary"]
    skipped = result["meta"]["rules_skipped"]
    print(f"[ct-baseline-diff] baseline={result['meta']['baseline_certs']} "
          f"current={result['meta']['current_certs']} "
          f"domain={len(domains)} now={result['meta']['now']}")
    print(f"[ct-baseline-diff] findings: {s['findings_total']} "
          f"({', '.join(f'{k}={v}' for k, v in s['by_severity'].items()) or '-'})")
    for f in result["findings"][:10]:
        print(f"  [{f['severity']:8}] {f['code']:16} {f['name']}")
    if skipped:
        print(f"[ct-baseline-diff] rules skipped: {'; '.join(skipped)}")
    if args.fail_on:
        sev = s["by_severity"]
        hit = (args.fail_on == "any" and s["findings_total"] > 0) or \
              (args.fail_on == "high" and (sev.get("critical", 0)
                                           + sev.get("high", 0)) > 0) or \
              (args.fail_on == "critical" and sev.get("critical", 0) > 0)
        if hit:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
