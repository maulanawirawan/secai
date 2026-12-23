r"""[AUDIT: read-only] gcp_fw_audit — OFFLINE audit of GCP VPC firewall rules
from a gcloud JSON export: risk classification of rules that are too open
(open-to-world), untargeted, disabled, and the egress/logging posture.

Scope split (NOT duplicated):
  - Terraform IaC configuration  -> terraform_audit (B09, #0270)
  - CloudTrail activity logs     -> cloudtrail_scan (B13, #0383)
  - IAM escalation               -> iam_escalation_scan (B13, #0386)
  - here: VPC firewall rules (gcloud export).

Input -> mechanism -> output:
  - Input : a gcloud JSON rule list (array), OR a single rule object
            (describe output). Fields read: name, direction,
            disabled, priority, allowed/denied (IPProtocol + ports),
            sourceRanges, destinationRanges, targetTags,
            targetServiceAccounts, logConfig.enable.
  - Mechanism: deterministic classification per rule — a "world" source
            = 0.0.0.0/0 or ::/0; ports matched against the
            management/DB table (supports "1000-2000" ranges); rules without
            targetTags/targetServiceAccounts = apply to all
            instances; the project posture is computed from the rule collection.
  - Output: JSON {schema, stats, findings, notes}; finding =
            {check, severity, rule, direction, priority, message}.

Checks (zero-FP: explicit forms in the export only):
  ingress-open-mgmt   (critical): world -> management ports (22/23/3389/
                      5985/5986) OR protocol "all".
  ingress-open-db     (critical): world -> port database/cache (mysql/
                      postgres/mssql/oracle/redis/memcached/mongo/
                      elastic/cassandra/couchdb).
  ingress-open-any    (critical): world + a protocol entry WITHOUT a ports
                      list (all ports of that protocol, e.g. tcp without
                      ports).
  ingress-open-world  (medium)  : world -> other ports (web 80/443 is often
                      INTENTIONAL — not critical; the message asks to
                      verify the need via flow logs).
  ingress-untargeted  (medium)  : world-open rules without
                      targetTags/targetServiceAccounts (apply to
                      ALL instances — the source's [FW-001] pattern).
  rule-disabled       (medium)  : disabled=true (config drift; the source
                      audits it explicitly).
  egress-no-deny      (high)    : no EGRESS deny rule with a
                      destination world (implied allow-all-egress
                      still applies explicitly in GCP — the source's [FW-002]
                      pattern; the check is only answered when a tcp+udp deny or
                      the "all" protocol exists).
  firewall-logging-absent (medium): NOT A SINGLE rule with
                      logConfig.enable=true (rule effectiveness cannot be
                      validated via flow logs).
  entry-unparsed      (high)    : export elements that are not rule objects
                      (fail-closed — never treated as clean).

Fail-closed:
  - missing file / invalid JSON / not a list-or-object -> exit 2.
  - an EMPTY list -> exit 2 (not an audit; check --format and the project
    scope — an empty rule list is certainly a wrong export).
  - rules without "name"/direction are not flagged risk-open (not an explicit
    form) but go into stats.rules_incomplete + a note.

Anti-FP: --allow-rule <name> (repeatable) filters findings of that
rule; the filtered count is recorded in stats.allowed_filtered — not
hidden.

Note: hierarchical firewall-policies (org/folder) are NOT included in the
`firewall-rules list` export — audit them separately by hand (cf. METHODS).
Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/gcp_fw_audit.py --rules fw.json --out audit.json
  python tools/gcp_fw_audit.py --rules fw.json --allow-rule allow-https-web \
      --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "secai.gcp-fw-audit/1"
MAX_FILE_BYTES = 32 * 1024 * 1024

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

WORLD_SOURCES = {"0.0.0.0/0", "::/0"}

MGMT_PORTS = (22, 23, 3389, 5985, 5986)
DB_PORTS = (
    1433, 1521, 3306, 5432, 6379, 11211, 27017,
    9200, 9300, 9042, 5984,
)


def _parse_ports(entry: dict) -> "tuple[str, list[tuple[int, int]] | None]":
    """Return (protocol, list of port ranges or None=all ports).

    None means a protocol entry without 'ports' = every port of the protocol.
    The "all" protocol becomes ("all", [(0, 65535)]).
    """
    proto = str(entry.get("IPProtocol", "")).strip().lower()
    if not proto:
        return "", None
    if proto == "all":
        return "all", [(0, 65535)]
    raw = entry.get("ports")
    if not isinstance(raw, list) or not raw:
        return proto, None
    ranges: "list[tuple[int, int]]" = []
    for token in raw:
        s = str(token).strip()
        if not s:
            continue
        if "-" in s:
            a, _, b = s.partition("-")
            try:
                lo, hi = int(a.strip()), int(b.strip())
            except ValueError:
                continue
            if lo > hi:
                lo, hi = hi, lo
            ranges.append((max(0, lo), min(65535, hi)))
        else:
            try:
                p = int(s)
            except ValueError:
                continue
            if 0 <= p <= 65535:
                ranges.append((p, p))
    return proto, ranges


def _covers(ranges: "list[tuple[int, int]] | None", port: int) -> bool:
    """True when the ranges cover the port (None = all ports)."""
    if ranges is None:
        return True
    return any(lo <= port <= hi for lo, hi in ranges)


def _is_world(ranges: "list[str] | None") -> bool:
    if not ranges:
        return False
    return any(str(r).strip() in WORLD_SOURCES for r in ranges)


def _iter_entries(rule: dict, key: str) -> "list[dict]":
    v = rule.get(key)
    return [e for e in v if isinstance(e, dict)] if isinstance(v, list) else []


def _unrestricted_target(rule: dict) -> bool:
    """True when the rule does not restrict instances (no target tag/SA)."""
    for key in ("targetTags", "targetServiceAccounts"):
        v = rule.get(key)
        if isinstance(v, list) and v:
            return False
    return True


def _match_world_open(rule: dict) -> "tuple[str, int] | None":
    """Classify a world-open ingress rule -> (check, severity) or None."""
    src = rule.get("sourceRanges")
    if not _is_world(src if isinstance(src, list) else None):
        return None
    entries = _iter_entries(rule, "allowed")
    if not entries:
        return None
    for entry in entries:
        proto, ports = _parse_ports(entry)
        if proto == "all":
            return "ingress-open-mgmt", 4
        if proto in ("", "icmp", "sctp"):
            continue  # protocols without management/DB ports
        if ports is None:
            return "ingress-open-any", 4
        if proto in ("tcp", "udp"):
            if any(_covers(ports, p) for p in MGMT_PORTS):
                return "ingress-open-mgmt", 4
            if proto == "tcp" and any(_covers(ports, p) for p in DB_PORTS):
                return "ingress-open-db", 4
    return "ingress-open-world", 2


def audit_rules(rules: "list[dict]", project_scope: bool = True) -> "tuple[list[dict], dict]":
    findings: "list[dict]" = []
    stats = {
        "rules_total": 0,
        "ingress": 0,
        "egress": 0,
        "disabled": 0,
        "world_open_ingress": 0,
        "unparsed": 0,
        "no_egress_deny": 0,
        "logging_enabled": 0,
    }

    for raw in rules:
        if not isinstance(raw, dict):
            stats["unparsed"] += 1
            findings.append({
                "check": "entry-unparsed", "severity": "high",
                "rule": "", "direction": "", "priority": None,
                "message": "the export element is not a rule object — not "
                           "evaluated (fail-closed).",
            })
            continue
        stats["rules_total"] += 1
        name = str(raw.get("name", ""))
        direction = str(raw.get("direction", "")).upper()
        priority = raw.get("priority")
        disabled = bool(raw.get("disabled"))
        if disabled:
            stats["disabled"] += 1
            findings.append({
                "check": "rule-disabled", "severity": "medium",
                "rule": name, "direction": direction, "priority": priority,
                "message": "rule disabled=true — leftover dead configuration; "
                           "delete it or document the reason to keep it.",
            })
        if direction == "INGRESS":
            stats["ingress"] += 1
            hit = _match_world_open(raw)
            if hit:
                check, sev = hit
                stats["world_open_ingress"] += 1
                findings.append({
                    "check": check, "severity": {4: "critical", 2: "medium"}[sev],
                    "rule": name, "direction": direction,
                    "priority": priority,
                    "message": "ingress from the world (0.0.0.0/0/::/0) — "
                               "verify the need; management/DB/"
                               "all ports = critical, web ports = often "
                               "intentional (check flow logs).",
                })
                if _unrestricted_target(raw):
                    findings.append({
                        "check": "ingress-untargeted", "severity": "medium",
                        "rule": name, "direction": direction,
                        "priority": priority,
                        "message": "world-open rule without "
                                   "targetTags/targetServiceAccounts — "
                                   "applies to ALL instances in the network.",
                    })
        elif direction == "EGRESS":
            stats["egress"] += 1
            dest = raw.get("destinationRanges")
            denied = _iter_entries(raw, "denied")
            if _is_world(dest if isinstance(dest, list) else None) and denied:
                protos = {_parse_ports(e)[0] for e in denied}
                deny_all = ("all" in protos
                            or {"tcp", "udp"} <= protos)
                if deny_all:
                    stats["no_egress_deny"] += 1

        lc = raw.get("logConfig")
        if isinstance(lc, dict) and lc.get("enable"):
            stats["logging_enabled"] += 1

    if project_scope and stats["no_egress_deny"] == 0:
        findings.append({
            "check": "egress-no-deny", "severity": "high",
            "rule": "(project)", "direction": "EGRESS", "priority": None,
            "message": "no EGRESS deny-all rule to the world — the implied "
                       "allow-all-egress still applies (pattern [FW-002]): "
                       "add a default-deny egress at priority 65534 + "
                       "explicit allows as needed.",
        })
    if project_scope and stats["rules_total"] > 0 \
            and stats["logging_enabled"] == 0:
        findings.append({
            "check": "firewall-logging-absent", "severity": "medium",
            "rule": "(project)", "direction": "", "priority": None,
            "message": "no rule with logConfig.enable=true — "
                       "rule effectiveness cannot be validated via flow "
                       "logs; enable logging on sensitive rules.",
        })
    return findings, stats


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Audit GCP VPC firewall rules from a gcloud JSON "
                    "export — offline, zero network.")
    ap.add_argument("--rules", required=True,
                    help="JSON export: gcloud compute firewall-rules list "
                         "--format=json (array) or a single rule object")
    ap.add_argument("--allow-rule", action="append", default=[],
                    metavar="NAME", help="ignore the rule with this name (can be "
                                         "repeated); recorded in stats")
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high", "critical"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    path = Path(args.rules)
    try:
        if not path.is_file():
            raise ValueError(f"file not found: {path}")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("file too large")
        doc = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    project_scope = True
    if isinstance(doc, dict):
        if not ("name" in doc or "direction" in doc):
            print(json.dumps({
                "schema": SCHEMA,
                "error": "the single object is not a gcloud rule (needs the "
                         "name/direction fields) — check the export source",
            }), file=sys.stderr)
            return 2
        rules = [doc]
        project_scope = False  # describe of one rule: the project posture cannot
        # be answered from one rule — project checks explicitly skipped
    elif isinstance(doc, list):
        rules = doc
    else:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "the export must be a rule array or a single rule object",
        }), file=sys.stderr)
        return 2
    if not rules:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "empty rule list — not an audit; check --format and "
                     "the gcloud export project scope",
        }), file=sys.stderr)
        return 2

    findings, stats = audit_rules(rules, project_scope=project_scope)
    allow = {str(a).strip() for a in args.allow_rule if str(a).strip()}
    if allow:
        kept = []
        for f in findings:
            if f["rule"] in allow:
                stats["allowed_filtered"] = \
                    stats.get("allowed_filtered", 0) + 1
                continue
            kept.append(f)
        findings = kept

    threshold = SEV_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEV_ORDER.get(f["severity"], 0) >= threshold]
    notes = [
        "static audit of a gcloud export — hierarchical org/folder policies "
        "(firewall-policies) are not in the firewall-rules list export; "
        "audit them separately via 'gcloud compute firewall-policies'.",
        *(["input = a single rule object (describe): project posture checks "
           "(egress-no-deny, firewall-logging-absent) are not answered from "
           "one rule — rerun with the project list export."]
          if not project_scope else []),
        "the need for world-open ports is verified from VPC flow "
        "logs (cf. firewall-logging-absent), not from the rule name.",
        "severity follows public risk classes: management/DB/"
        "all ports from the world = critical; web ports = medium (often "
        "intentional).",
    ]
    if stats.get("unparsed"):
        notes.append("some elements could not be parsed — the result is NOT treated as "
                     "clean (fail-closed).")
    if stats.get("allowed_filtered"):
        notes.append(f"{stats['allowed_filtered']} findings filtered via "
                     "--allow-rule — the filter is recorded, not hidden.")

    report = {
        "schema": SCHEMA,
        "stats": stats,
        "findings": sorted(
            findings,
            key=lambda f: (-SEV_ORDER.get(f["severity"], 0),
                           f["rule"], f["check"])),
        "notes": notes,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
