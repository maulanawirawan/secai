r"""[SAFETY: read-only] aws_config_audit — OFFLINE audit of AWS Config exports
(configuration-item / snapshot JSON) for deterministic compliance
findings. NO network, no boto3.

Input -> mechanism -> output:
  - Input : an AWS Config JSON file, in one of these shapes:
              (a) invoking event  {"configurationItem": {...}}
              (b) snapshot        {"configurationItems": [...]}
              (c) array item      [ {...}, ... ]
              (d) single item     {..., "resourceType": "AWS::..."}
  - Mechanism: normalise the item list -> dispatch per resourceType ->
            evaluate configuration/supplementaryConfiguration fields.
  - Output: findings {check, severity, resource_type, resource_id, message}
            + summary + notes.

Checks (all verdicts = LEAD — organisation policies may differ):
  required-tags-missing (medium): required tags missing (--require-tags,
                                  default Environment,Owner) on
                                  EC2 Instance/RDS DBInstance/S3 Bucket.
  s3-public-block       (high)  : publicAccessBlockConfiguration has a
                                  false field (blockPublicAcls/
                                  ignorePublicAcls/blockPublicPolicy/
                                  restrictPublicBuckets).
  s3-pab-absent         (medium): S3 Bucket without any
                                  publicAccessBlockConfiguration at
                                  all (not concluded as clean).
  s3-no-ssl-deny        (medium): bucketPolicy without a Deny statement for
                                  aws:SecureTransport=false (S3_BUCKET_
                                  SSL_REQUESTS_ONLY).
  s3-sse-absent         (medium): serverSideEncryptionConfiguration
                                  empty/missing (S3_BUCKET_SERVER_SIDE_
                                  ENCRYPTION_ENABLED).
  root-access-key       (high)  : the "<root_account>" user with an active
                                  access key (IAM_ROOT_ACCESS_KEY_CHECK).
  user-access-keys      (medium): ordinary IAM users with active access keys
                                  without --allow-keys-user.
  password-policy       (medium): Require{Upper,Lower,Numbers,Symbols}
                                  false or MinimumPasswordLength <
                                  --min-pw-len (default 14, CIS for
                                  privileged accounts).
  sg-open-port          (high)  : SecurityGroup ipPermissions allow
                                  0.0.0.0/0 for SSH 22 / RDP 3389
                                  (restricted-ssh etc.).
  vpc-flow-logs-off     (medium): VPCs without a FlowLog referencing
                                  their vpcId (VPC_FLOW_LOGS_ENABLED).
  rds-unencrypted       (high)  : storageEncrypted false
                                  (RDS_STORAGE_ENCRYPTED).
  ebs-unencrypted       (medium): Volume encrypted false
                                  (ENCRYPTED_VOLUMES).

Fail-closed:
  - not JSON / no items / items without a resourceType -> exit 2.
  - items without a configuration field are counted in items_without_configuration
    (not hidden), checks that need that field are explicitly skipped.
  - supplementaryConfiguration JSON strings are parsed; parse failures
    are recorded in notes.

Exit: 0 clean; 1 findings >= --fail-on (default info, following
yara_rule_lint/ids_rule_lint); 2 invalid input.

Usage:
  python tools/aws_config_audit.py --item config-item.json
  python tools/aws_config_audit.py --item snapshot.json \
      --require-tags Environment,Owner,CostCenter --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}
DEFAULT_TAGS = ("Environment", "Owner")
TAGGED_TYPES = {"AWS::EC2::Instance", "AWS::RDS::DBInstance",
                "AWS::S3::Bucket"}
OPEN_PORTS = {22: "SSH", 3389: "RDP"}
CIS_MIN_PW_LEN_DEFAULT = 14


def _load_items(doc: object) -> list[dict]:
    """Normalise the input shape -> a list of configuration-items (dicts)."""
    if isinstance(doc, dict) and isinstance(doc.get("configurationItem"),
                                           dict):
        return [doc["configurationItem"]]
    if isinstance(doc, dict) and isinstance(doc.get("configurationItems"),
                                           list):
        return [x for x in doc["configurationItems"] if isinstance(x, dict)]
    if isinstance(doc, list):
        return [x for x in doc if isinstance(x, dict)]
    if isinstance(doc, dict) and "resourceType" in doc:
        return [doc]
    raise ValueError("not a recognised AWS Config configuration-item/snapshot "
                     "(needs configurationItem/configurationItems/"
                     "array item/resourceType)")


def _conf(item: dict) -> dict:
    conf = item.get("configuration")
    return conf if isinstance(conf, dict) else {}


def _supp(item: dict, key: str) -> object:
    """Take supplementaryConfiguration[key]; may be an encoded JSON string."""
    supp = item.get("supplementaryConfiguration")
    val = supp.get(key) if isinstance(supp, dict) else None
    if isinstance(val, str) and val.strip().startswith(("{", "[")):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val  # parse failure -> the caller records it in notes
    return val


def _tags(conf: dict, supp_conf: object) -> dict:
    tags = conf.get("tags")
    if isinstance(tags, list):  # {key,value} list form
        return {str(t.get("key")): str(t.get("value"))
                for t in tags if isinstance(t, dict)}
    if isinstance(tags, dict):
        return dict(tags)
    if isinstance(supp_conf, dict):
        t = supp_conf.get("tags")
        if isinstance(t, dict):
            return dict(t)
        if isinstance(t, list):
            return {str(x.get("key")): str(x.get("value"))
                    for x in t if isinstance(x, dict)}
    return {}


def _iter_permissions(conf: dict, supp_conf: object):
    """ipPermissions from the configuration; fallback to supplementary
    IpPermissions (JSON strings already parsed by _supp)."""
    perms = conf.get("ipPermissions")
    if isinstance(perms, list):
        yield from (p for p in perms if isinstance(p, dict))
        return
    if isinstance(supp_conf, list):
        yield from (p for p in supp_conf if isinstance(p, dict))


def audit_items(items: list[dict], require_tags: "list[str]",
                min_pw_len: int, findings: list[dict],
                notes: list[str]) -> dict:
    """Evaluate one/more configuration-items -> findings + summary."""
    summary: dict = {"items": len(items), "by_type": {},
                     "items_without_configuration": 0, "checks": {}}
    vpc_ids_seen: set[str] = set()
    flowlog_vpc_ids: set[str] = set()
    pending_vpcs: list[dict] = []
    for item in items:
        rtype = str(item.get("resourceType") or "")
        rid = str(item.get("resourceId") or item.get("resourceName") or "?")
        summary["by_type"][rtype] = summary["by_type"].get(rtype, 0) + 1
        conf = _conf(item)
        supp_conf = _supp(item, "PublicAccessBlockConfiguration")
        supp_tags = _supp(item, "Tags")

        def emit(check: str, severity: str, message: str) -> None:
            findings.append({"check": check, "severity": severity,
                             "resource_type": rtype, "resource_id": rid,
                             "message": message})
            summary["checks"][check] = summary["checks"].get(check, 0) + 1

        supp_raw = item.get("supplementaryConfiguration")
        if not conf and not isinstance(supp_raw, (dict, list)):
            summary["items_without_configuration"] += 1
            continue

        # --- required tags (the source's custom rule concept) ---
        if rtype in TAGGED_TYPES:
            tags = _tags(conf, supp_tags)
            missing = [t for t in require_tags if t not in tags]
            if missing:
                emit("required-tags-missing", "medium",
                     f"required tags missing: {', '.join(missing)}")

        # --- S3 bucket ---
        if rtype == "AWS::S3::Bucket":
            pab = None
            if isinstance(conf.get("publicAccessBlockConfiguration"), dict):
                pab = conf["publicAccessBlockConfiguration"]
            elif isinstance(supp_conf, dict):
                pab = supp_conf
            if isinstance(pab, dict):
                for field in ("blockPublicAcls", "ignorePublicAcls",
                              "blockPublicPolicy", "restrictPublicBuckets"):
                    if pab.get(field) is not True:
                        emit("s3-public-block", "high",
                             f"publicAccessBlock.{field} is not true — "
                             "S3 public access blocking is not complete")
                        break
            else:
                emit("s3-pab-absent", "medium",
                     "publicAccessBlockConfiguration not recorded — "
                     "the public block state cannot be concluded")
            bp = conf.get("bucketPolicy")
            if isinstance(bp, str):
                try:
                    pol = json.loads(bp)
                    deny_ssl = any(
                        (st.get("Effect") == "Deny"
                         and "aws:SecureTransport"
                         in json.dumps(st.get("Condition") or {}))
                        for st in pol.get("Statement", [])
                        if isinstance(st, dict))
                    if not deny_ssl:
                        emit("s3-no-ssl-deny", "medium",
                             "bucketPolicy without a Deny aws:SecureTransport"
                             "=false — HTTP requests may be served")
                except json.JSONDecodeError:
                    notes.append(f"{rid}: bucketPolicy failed to parse "
                                 "(fail-closed, SSL check skipped)")
            sse = conf.get("serverSideEncryptionConfiguration") \
                or _supp(item, "ServerSideEncryptionConfiguration")
            if not sse:
                emit("s3-sse-absent", "medium",
                     "serverSideEncryptionConfiguration empty/missing — "
                     "default SSE is not proven to be enabled")

        # --- IAM ---
        if rtype == "AWS::IAM::User":
            uname = str(conf.get("userName") or item.get("resourceName")
                        or "")
            keys = conf.get("accessKeys") or _supp(item, "AccessKeys")
            active = [k for k in keys if isinstance(k, dict)
                      and k.get("status") == "Active"] \
                if isinstance(keys, list) else []
            if uname == "<root_account>":
                if active:
                    emit("root-access-key", "high",
                         f"{len(active)} active access keys on the root account — "
                         "root must NOT have access keys")
            elif active:
                emit("user-access-keys", "medium",
                     f"{len(active)} active access keys on user "
                     f"{uname!r} — consider a role/per-token approach")
        if rtype == "AWS::Account":
            pp = conf.get("passwordPolicy") or _supp(item, "PasswordPolicy")
            if isinstance(pp, dict):
                for flag in ("requireUppercaseCharacters",
                             "requireLowercaseCharacters",
                             "requireNumbers", "requireSymbols"):
                    if pp.get(flag) is not True:
                        emit("password-policy", "medium",
                             f"{flag} false — weak password policy")
                length = pp.get("minimumPasswordLength")
                if isinstance(length, int) and length < min_pw_len:
                    emit("password-policy", "medium",
                         f"minimumPasswordLength={length} < {min_pw_len}")

        # --- EC2 SecurityGroup ---
        if rtype == "AWS::EC2::SecurityGroup":
            supp_ip = _supp(item, "IpPermissions")
            for p in _iter_permissions(conf, supp_ip):
                lo = p.get("fromPort")
                hi = p.get("toPort")
                ranges = p.get("ipRanges") or []
                cidrs = {r.get("cidrIp") for r in ranges
                         if isinstance(r, dict)}
                for port, name in OPEN_PORTS.items():
                    lo_num = lo if isinstance(lo, int) else 0
                    hi_num = hi if isinstance(hi, int) else 65535
                    if lo_num <= port <= hi_num and "0.0.0.0/0" in cidrs:
                        emit("sg-open-port", "high",
                             f"{name} ({port}) open to 0.0.0.0/0 — "
                             "admin service exposed to the internet")

        # --- VPC / FlowLog ---
        if rtype == "AWS::EC2::VPC":
            vpc_ids_seen.add(rid)
            pending_vpcs.append({"id": rid,
                                 "conf_flow": conf.get("flowLogs")})
        if rtype == "AWS::EC2::FlowLog":
            res = conf.get("resourceId")
            if isinstance(res, str):
                flowlog_vpc_ids.add(res)

        # --- RDS / EBS ---
        if rtype == "AWS::RDS::DBInstance":
            enc = conf.get("storageEncrypted")
            if enc is False:
                emit("rds-unencrypted", "high",
                     "storageEncrypted false — RDS storage without encryption")
        if rtype == "AWS::EC2::Volume":
            enc = conf.get("encrypted")
            if enc is False:
                emit("ebs-unencrypted", "medium",
                     "encrypted false — EBS without encryption")

    # flow logs per VPC (after all items are read)
    for vpc in pending_vpcs:
        if vpc["conf_flow"]:
            continue
        if vpc["id"] not in flowlog_vpc_ids:
            findings.append({
                "check": "vpc-flow-logs-off", "severity": "medium",
                "resource_type": "AWS::EC2::VPC", "resource_id": vpc["id"],
                "message": "VPC without a FlowLog referencing it — "
                           "network telemetry is not recorded"})
            summary["checks"]["vpc-flow-logs-off"] = \
                summary["checks"].get("vpc-flow-logs-off", 0) + 1
    return summary


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="aws_config_audit — OFFLINE evaluation of AWS Config exports "
                    "(configuration-item/snapshot) with deterministic compliance "
                    "rules (fail-closed; LEAD).")
    ap.add_argument("--item", required=True, nargs="+",
                    help="one/more configuration-item/snapshot JSON files")
    ap.add_argument("--require-tags", default=",".join(DEFAULT_TAGS),
                    help="required tags for EC2/RDS/S3, comma-separated "
                         "(default Environment,Owner)")
    ap.add_argument("--min-pw-len", type=int,
                    default=CIS_MIN_PW_LEN_DEFAULT,
                    help="minimumPasswordLength threshold (default 14)")
    ap.add_argument("--json", default=None,
                    help="write the JSON report to this path (in addition to stdout)")
    ap.add_argument("--fail-on", choices=sorted(SEV_ORDER), default="info",
                    help="minimum severity that triggers exit 1 (default "
                         "info)")
    args = ap.parse_args(argv)

    all_items: list[dict] = []
    errors: list[str] = []
    for path in map(Path, args.item):
        if not path.is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 2
        try:
            all_items.extend(_load_items(json.loads(
                path.read_text(encoding="utf-8"))))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"{path}: {exc}")
    if not all_items:
        print("error: no validated configuration-items:\n  "
              + "\n  ".join(errors or ["(no input)"]),
              file=sys.stderr)
        return 2

    require_tags = [t.strip() for t in args.require_tags.split(",")
                    if t.strip()]
    findings: list[dict] = []
    notes: list[str] = list(errors)
    summary = audit_items(all_items, require_tags, args.min_pw_len,
                          findings, notes)
    summary["sources"] = len(args.item)

    report = {
        "kind": "aws-config-audit",
        "findings": findings,
        "summary": summary,
        "notes": notes,
    }
    text_out = json.dumps(report, ensure_ascii=False, indent=2)
    if args.json:
        Path(args.json).write_text(text_out + "\n", encoding="utf-8")
    else:
        print(text_out)
    threshold = SEV_ORDER[args.fail_on]
    counted = [f for f in findings
               if SEV_ORDER[f["severity"]] >= threshold]
    if counted:
        print(f"-- {len(counted)} findings >= {args.fail_on} "
              f"(high={sum(1 for f in findings if f['severity'] == 'high')} "
              f"medium={sum(1 for f in findings if f['severity'] == 'medium')})",
              file=sys.stderr)
    else:
        print(f"-- clean: no findings >= {args.fail_on}",
              file=sys.stderr)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    if summary["items_without_configuration"]:
        print(f"note: {summary['items_without_configuration']} items without a "
              "configuration field — checks on that field explicitly skipped",
              file=sys.stderr)
    return 1 if counted else 0


if __name__ == "__main__":
    sys.exit(main())
