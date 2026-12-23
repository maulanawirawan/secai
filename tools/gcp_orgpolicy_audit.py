r"""[AUDIT: read-only] gcp_orgpolicy_audit — OFFLINE audit of GCP Organization
Policy coverage from a gcloud JSON export: missing essential security
constraints, dry-run, weak (enforced=false / allValues=ALLOW /
restoreDefault), and listPolicy exceptions.

Scope: org/folder/project POLICY guardrails — different from VPC firewall
rules (gcp_fw_audit, #0630) and IAM escalation (iam_escalation_scan,
B13); not duplicated.

Input -> mechanism -> output:
  - Input : a JSON list of policies (array). Fields: constraint,
            booleanPolicy.enforced, listPolicy.allValues/
            allowedValues/deniedValues, restoreDefault, dryRunSpec
            (dry-run policies appear as separate entries).
  - Mechanism: map constraint -> status (enforced-valid / dry-run /
            weak / restore-default / missing), then compare with the
            expected baseline (boolean-enforced, list-deny, present).
  - Output: JSON {schema, stats, findings, notes}; finding =
            {check, severity, constraint, message}.

Checks (zero-FP: explicit forms in the export only):
  constraint-missing        (high): a baseline constraint is not in the
                            export (a short explicit list — not yet
                            set in the org scope).
  constraint-weak           (high): booleanPolicy.enforced=false,
                            OR list-deny with allValues != DENY,
                            OR restoreDefault (reset to the Google
                            Google).
  constraint-dry-run        (medium): only a dryRunSpec exists
                            (impact monitored, NOT yet enforced).
  constraint-exceptions     (medium): listPolicy with explicit allowedValues/
                            deniedValues (legitimate exceptions
                            such as bastions — ask for review + record the
                            owner, not a block).
  entry-unparsed            (high): elements that are not objects / without a
                            known spec (fail-closed).

Baseline (from the source table; --skip-constraint for anti-FP):
  compute.vmExternalIpAccess            (list-deny)
  gcp.resourceLocations                 (present)
  iam.disableServiceAccountKeyCreation  (boolean)
  iam.automaticIamGrantsForDefaultServiceAccounts (boolean)
  compute.requireOsLogin                (boolean)
  compute.disableSerialPortAccess       (boolean)
  storage.uniformBucketLevelAccess      (boolean)
  sql.restrictPublicIp                  (boolean)

Fail-closed:
  - missing file / invalid JSON / not an array -> exit 2.
  - an EMPTY list -> exit 2 (not an audit; wrong scope/--format flag —
    an org without any policies is stated via
    constraint-missing findings from a correct export, not from an
    empty export that cannot be told apart).
  - constraints outside the baseline are counted in stats.extra_constraints
    (inventory, not findings).

Note: per-scope exports (org/folder/project) do not include
cross-scope inheritance effects — compare org vs folder vs
project exports manually when a hierarchy is used (cf. METHODS).
Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/gcp_orgpolicy_audit.py --policies orgpolicy.json --out audit.json
  python tools/gcp_orgpolicy_audit.py --policies orgpolicy.json \
      --skip-constraint constraints/sql.restrictPublicIp --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "secai.gcp-orgpolicy-audit/1"
MAX_FILE_BYTES = 16 * 1024 * 1024

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# source baseline: constraint -> expectation
BASELINE: "dict[str, str]" = {
    "constraints/compute.vmExternalIpAccess": "list-deny",
    "constraints/gcp.resourceLocations": "present",
    "constraints/iam.disableServiceAccountKeyCreation": "boolean",
    "constraints/iam.automaticIamGrantsForDefaultServiceAccounts": "boolean",
    "constraints/compute.requireOsLogin": "boolean",
    "constraints/compute.disableSerialPortAccess": "boolean",
    "constraints/storage.uniformBucketLevelAccess": "boolean",
    "constraints/sql.restrictPublicIp": "boolean",
}


def _classify_spec(policy: dict) -> "str | None":
    """Return 'valid' / 'weak' / 'exceptions' / 'restore' / None."""
    bp = policy.get("booleanPolicy")
    if isinstance(bp, dict):
        return "valid" if bp.get("enforced") is True else "weak"
    lp = policy.get("listPolicy")
    if isinstance(lp, dict):
        all_values = str(lp.get("allValues", "")).upper()
        if all_values == "DENY":
            return "valid"
        if all_values == "ALLOW":
            return "weak"
        if isinstance(lp.get("allowedValues"), list) \
                and lp["allowedValues"]:
            return "exceptions"
        if isinstance(lp.get("deniedValues"), list) \
                and lp["deniedValues"]:
            return "exceptions"
        return "weak"  # a listPolicy with no content at all = not binding
    if "restoreDefault" in policy:
        return "restore"
    return None


def audit_policies(policies: "list[dict]") -> "tuple[list[dict], dict]":
    findings: "list[dict]" = []
    stats = {
        "entries_total": 0,
        "entries_dryrun": 0,
        "constraints_enforced": 0,
        "constraints_dryrun_only": 0,
        "extra_constraints": 0,
        "unparsed": 0,
    }

    # best status rank per constraint: valid > exceptions > weak/restore
    RANK = {"valid": 3, "exceptions": 2, "weak": 1, "restore": 1}
    status_map: "dict[str, str]" = {}
    dryrun_constraints: "set[str]" = set()

    for raw in policies:
        if not isinstance(raw, dict):
            stats["unparsed"] += 1
            findings.append({
                "check": "entry-unparsed", "severity": "high",
                "constraint": "",
                "message": "the export element is not a policy object — not "
                           "evaluated (fail-closed).",
            })
            continue
        stats["entries_total"] += 1
        constraint = str(raw.get("constraint", "")).strip()
        spec = _classify_spec(raw)
        if spec is None:
            dr = raw.get("dryRunSpec")
            if isinstance(dr, dict):
                stats["entries_dryrun"] += 1
                if constraint:
                    dryrun_constraints.add(constraint)
                continue
            stats["unparsed"] += 1
            findings.append({
                "check": "entry-unparsed", "severity": "high",
                "constraint": constraint,
                "message": "policy without a known booleanPolicy/listPolicy/"
                           "restoreDefault/dryRunSpec — "
                           "not evaluated (fail-closed).",
            })
            continue
        if not constraint:
            stats["unparsed"] += 1
            findings.append({
                "check": "entry-unparsed", "severity": "high",
                "constraint": "",
                "message": "policy object without a constraint field — cannot "
                           "be mapped (fail-closed).",
            })
            continue
        cur = status_map.get(constraint)
        if cur is None or RANK[spec] > RANK[cur]:
            status_map[constraint] = spec

    stats["constraints_enforced"] = sum(
        1 for v in status_map.values() if v == "valid")
    all_seen = set(status_map) | dryrun_constraints
    stats["extra_constraints"] = sum(1 for c in all_seen if c not in BASELINE)

    for constraint in BASELINE:
        expectation = BASELINE[constraint]
        status = status_map.get(constraint)
        if status == "valid":
            continue
        if status is None and constraint in dryrun_constraints:
            stats["constraints_dryrun_only"] += 1
            findings.append({
                "check": "constraint-dry-run", "severity": "medium",
                "constraint": constraint,
                "message": "only a dryRunSpec exists — the impact is monitored "
                           "but not enforced; finish the dry run and then "
                           "set an effective policy.",
            })
            continue
        if status is None:
            findings.append({
                "check": "constraint-missing", "severity": "high",
                "constraint": constraint,
                "message": f"baseline constraint ({expectation}) is not in "
                           "the export — not yet set in this scope; "
                           "Google's default guardrail applies.",
            })
            continue
        if status == "weak":
            findings.append({
                "check": "constraint-weak", "severity": "high",
                "constraint": constraint,
                "message": "the policy exists but is not binding "
                           "(enforced=false / allValues=ALLOW / listPolicy "
                           "empty) — the same effect as not being set.",
            })
        elif status == "restore":
            findings.append({
                "check": "constraint-weak", "severity": "high",
                "constraint": constraint,
                "message": "restoreDefault — the constraint is reset to "
                           "Google's default behaviour (not binding).",
            })
        elif status == "exceptions" and expectation == "list-deny":
            findings.append({
                "check": "constraint-exceptions", "severity": "medium",
                "constraint": constraint,
                "message": "listPolicy with an explicit value list — "
                           "exceptions (e.g. bastions) are legitimate when "
                           "reviewed: make sure the owner + reason are "
                           "documented.",
            })
        # exceptions with the 'present' expectation (resourceLocations):
        # the existence of a list policy is enough = not a finding
    return findings, stats


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="GCP Organization Policy coverage audit from a gcloud JSON "
                    "export — offline, zero network.")
    ap.add_argument("--policies", required=True,
                    help="JSON export: gcloud org-policies list "
                         "--organization=ORG_ID --format=json")
    ap.add_argument("--skip-constraint", action="append", default=[],
                    metavar="CONSTRAINT",
                    help="ignore this constraint (repeatable); recorded")
    ap.add_argument("--fail-on", default="high",
                    choices=["low", "medium", "high", "critical"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    path = Path(args.policies)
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

    if not isinstance(doc, list):
        print(json.dumps({
            "schema": SCHEMA,
            "error": "the export must be a JSON array of policies (use --format=json)",
        }), file=sys.stderr)
        return 2
    if not doc:
        print(json.dumps({
            "schema": SCHEMA,
            "error": "empty policy list — not an audit; check the scope "
                     "(org/folder/project) and the export --format",
        }), file=sys.stderr)
        return 2

    findings, stats = audit_policies(doc)
    skip = {str(s).strip() for s in args.skip_constraint if str(s).strip()}
    if skip:
        kept = []
        for f in findings:
            if f["constraint"] in skip:
                stats["skipped_constraints"] = \
                    stats.get("skipped_constraints", 0) + 1
                continue
            kept.append(f)
        findings = kept

    threshold = SEV_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEV_ORDER.get(f["severity"], 0) >= threshold]
    notes = [
        "per-scope coverage audit: the org-policies list export does not "
        "include inheritance effects across org/folder/project — "
        "compare each scope's export when a hierarchy is used.",
        "constraints outside the baseline are counted in stats.extra_constraints "
        "(inventory), not findings.",
        "dry-run policies (Policy Intelligence) are a legitimate rollout "
        "step — dry-run findings = a reminder to finish enforcement.",
    ]
    if stats.get("unparsed"):
        notes.append("some elements could not be parsed — the result is NOT treated as "
                     "clean (fail-closed).")
    if stats.get("skipped_constraints"):
        notes.append(f"{stats['skipped_constraints']} findings filtered via "
                     "--skip-constraint — the filter is recorded, not hidden.")

    report = {
        "schema": SCHEMA,
        "stats": stats,
        "findings": sorted(
            findings,
            key=lambda f: (-SEV_ORDER.get(f["severity"], 0),
                           f["constraint"], f["check"])),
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
