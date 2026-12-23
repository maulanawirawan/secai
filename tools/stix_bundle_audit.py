r"""[AUDIT: read-only] stix_bundle_audit — OFFLINE validation of STIX 2.1 bundles
(structure, ID grammar, required properties, reference integrity, indicator
patterns) + extraction of a flat IOC table for secai triage.

What is NOT ported (explicitly): TAXII 2.1 transport/poll/push
(network + API keys) and Medallion/OpenTAXII servers (deployment) =
ops; feed consumers just store the bundle JSON and then audit it
offline here (cf. intel_sync for feed freshness).

Why secai needs this: external intel bundles (ISAC/TIP/ATT&CK)
had no way in — manual validation = the risk of "findings read as
clean because they were silently skipped". This tool counts ALL
non-compliance (fail-closed) and extracts flat IOCs that can be
reused (cf. ioc_defang for defanging, campaign_correlate for
campaign correlation).

Input -> mechanism -> output:
  - Input : --bundle FILE (STIX 2.0/2.1 JSON bundle) — may be several.
  - Mechanism: (1) bundle: type=='bundle', id 'bundle--<uuid>',
            objects list; (2) per object: known type (SDO/SRO/SCO/
            meta), id grammar '<type>--<uuid>' + UUIDv4 for
            SDO/SRO (SCO = UUIDv5, version not checked), common
            properties (created; modified for SDO/SRO/language-content),
            format timestamp RFC 3339, modified >= created,
            relationship: source_ref/target_ref resolve di bundle
            (unresolved = a lead noting it may be an external reference),
            indicator: pattern_type, minimal pattern grammar,
            valid_from/valid_until + order; (3) duplicate versions
            (the same id several times) -> keep the newest modified, count
            stale ones; (4) IOC extraction from recognised patterns:
            ipv4-addr/ipv6-addr/domain-name/url/email-addr/file
            (hashes + name)/windows-registry-key.
  - Output: findings.json (secai contract) + per-file meta +
            flat iocs[] {type, value, indicator_id, name,
            hash_valid} ready for other triage tools.

Verdict: every non-compliance = a structural fact read from the
artefact -> status confirmed, verdict L2 REPRODUCED (snippet evidence);
fully clean validation -> exit 0.

Fail-closed: a file that is not a bundle / unparseable -> exit 2; objects
with a foreign type are COUNTED (type-unknown, medium) — never
skipped; broken timestamps are reported, not treated as valid.

Usage:
  python tools/stix_bundle_audit.py --bundle intel.json --out f.json
Exit: 0 valid, 1 non-compliance present, 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "secai.stix-bundle-audit/1"
MAX_FILE_BYTES = 64 * 1024 * 1024

SDO_TYPES = {
    "attack-pattern", "campaign", "course-of-action", "grouping",
    "identity", "incident", "indicator", "infrastructure",
    "intrusion-set", "malware", "malware-analysis", "note",
    "observed-data", "opinion", "report", "threat-actor", "tool",
    "vulnerability",
}
SRO_TYPES = {"relationship", "sighting"}
SCO_TYPES = {
    "artifact", "autonomous-system", "directory", "domain-name",
    "email-addr", "email-message", "file", "ipv4-addr", "ipv6-addr",
    "mac-addr", "mutex", "network-traffic", "process", "software",
    "url", "user-account", "windows-registry-key", "x509-certificate",
    "cryptographic-key", "cryptographic-hash", "archive-ext",
}
META_TYPES = {"language-content", "marking-definition",
              "extension-definition"}
KNOWN_TYPES = SDO_TYPES | SRO_TYPES | SCO_TYPES | META_TYPES

RE_STIX_ID = re.compile(r"^([a-z0-9-]+)--"
                        r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]"
                        r"{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")
RE_TS = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:\d{2})$")

RE_HASH_HEX = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$"
                         r"|^[0-9a-fA-F]{64}$")

RE_PAT_EXTRACT = [
    # (regex, ioc_type, group no for the value)
    (re.compile(r"\[ ?ipv4-addr ?: ?value ?=? ?'([^']+)'"), "ipv4"),
    (re.compile(r"\[ ?ipv6-addr ?: ?value ?=? ?'([^']+)'"), "ipv6"),
    (re.compile(r"\[ ?domain-name ?: ?value ?=? ?'([^']+)'"), "domain"),
    (re.compile(r"\[ ?url ?: ?value ?=? ?'([^']+)'"), "url"),
    (re.compile(r"\[ ?email-addr ?: ?value ?=? ?'([^']+)'"), "email"),
    (re.compile(r"\[ ?file ?: ?name ?=? ?'([^']+)'"), "filename"),
    (re.compile(r"\[ ?windows-registry-key ?: ?key ?=? ?'([^']+)'"),
     "registry"),
    (re.compile(r"\[ ?file ?: ?hashes ?\. ?'?([A-Za-z0-9-]+)'? ?=?"
                r" ?'([^']+)'"), "hash"),
]
HASH_ALG = {"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-512": 128,
            "sha256": 64, "sha1": 40, "md5": 32}


def parse_ts(text: str) -> datetime | None:
    if not isinstance(text, str) or not RE_TS.match(text):
        return None
    t = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(t)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def check_id(obj: dict) -> tuple[list[str], list[str]]:
    """-> (problems, uuid_hints). problems = non-compliance codes."""
    problems: list[str] = []
    otype = obj.get("type")
    oid = obj.get("id")
    m = RE_STIX_ID.match(str(oid or ""))
    if not isinstance(oid, str) or not m:
        problems.append("id-malformed")
        return problems, []
    if m.group(1) != otype:
        problems.append("id-type-mismatch")
    uid = uuid.UUID(m.group(2))
    if otype in (SDO_TYPES | SRO_TYPES | META_TYPES) and uid.version != 4:
        problems.append("id-not-uuidv4")
    return problems, [m.group(2)]


def minimal_pattern_check(pattern: str) -> bool:
    """MINIMALIST grammar: opened/closed with '[...]', contains ':' and
    one of the =/MATCHES/LIKE/IN operators — not a full parser."""
    if not isinstance(pattern, str):
        return False
    p = pattern.strip()
    if not (p.startswith("[") and p.endswith("]")):
        return False
    if ":" not in p:
        return False
    if not re.search(r"(=|!=|\bMATCHES\b|\bLIKE\b|\bIN\b)", p):
        return False
    return p.count("[") == p.count("]")


def extract_iocs(pattern: str, ind_id: str, ind_name: str) -> list[dict]:
    out: list[dict] = []
    for rx, itype, in RE_PAT_EXTRACT:
        for m in rx.finditer(pattern):
            if itype == "hash":
                alg, value = m.group(1), m.group(2)
                want = HASH_ALG.get(alg)
                valid = (want is not None and len(value) == want
                         and RE_HASH_HEX.match(value) is not None)
                out.append({"type": f"hash:{alg}", "value": value,
                            "indicator_id": ind_id,
                            "name": ind_name,
                            "hash_valid": bool(valid)})
            else:
                out.append({"type": itype, "value": m.group(1),
                            "indicator_id": ind_id,
                            "name": ind_name,
                            "hash_valid": None})
    return out


def audit_bundle(path: Path) -> tuple[list[dict], list[dict], dict]:
    """Audit one bundle file -> (findings, iocs, meta)."""
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise SystemExit(2)
    text = raw.decode("utf-8", "replace")
    try:
        data = json.loads(text)
    except ValueError:
        raise SystemExit(2)
    if not isinstance(data, dict) or data.get("type") != "bundle":
        raise SystemExit(2)
    findings: list[dict] = []
    iocs: list[dict] = []
    meta: dict = {"path": str(path), "objects": 0, "problems": 0,
                  "stale_versions": 0, "iocs_extracted": 0,
                  "type_counts": {}}

    bm = RE_STIX_ID.match(str(data.get("id") or ""))
    if not bm or bm.group(1) != "bundle":
        findings.append(_finding("bundle-id-malformed", "high", path,
                                 str(data.get("id")),
                                 "bundle id is not 'bundle--<uuidv4>'"))

    objs = data.get("objects")
    if not isinstance(objs, list):
        raise SystemExit(2)
    by_id: dict[str, dict] = {}
    all_ids: set[str] = set()
    stale = 0
    for obj in objs:
        if not isinstance(obj, dict):
            findings.append(_finding("object-not-dict", "medium", path,
                                     "not-dict", "object is not a mapping"))
            meta["objects"] += 1
            continue
        meta["objects"] += 1
        otype = obj.get("type")
        meta["type_counts"][str(otype)] = \
            meta["type_counts"].get(str(otype), 0) + 1
        oid = str(obj.get("id") or "")
        if otype not in KNOWN_TYPES:
            findings.append(_finding("type-unknown", "medium", path,
                                     oid, f"type '{otype}' is not among the "
                                          f"known STIX 2.1 types"))
            continue
        probs, _ = check_id(obj)
        for code in probs:
            findings.append(_finding(code, "medium", path, oid,
                                     f"id does not comply with the spec: {code}"))
        # common properties
        created = parse_ts(str(obj.get("created") or ""))
        modified = parse_ts(str(obj.get("modified") or ""))
        if otype not in SCO_TYPES and created is None:
            findings.append(_finding("missing-created", "medium", path,
                                     oid, "SDO/SRO without a valid created"))
        needs_modified = (otype in (SDO_TYPES | SRO_TYPES)
                          or otype == "language-content")
        if needs_modified and modified is None:
            findings.append(_finding("missing-modified", "medium", path,
                                     oid, "SDO/SRO without a valid modified"))
        if created and modified and modified < created:
            findings.append(_finding("modified-before-created",
                                     "medium", path, oid,
                                     "modified < created"))
        # duplicate versions (only SDO/SRO are versioned; SCOs are unique)
        if oid and (otype in SDO_TYPES | SRO_TYPES):
            all_ids.add(oid)
            prev = by_id.get(oid)
            if prev is None:
                by_id[oid] = obj
            else:
                stale += 1
                pm = parse_ts(str(prev.get("modified") or "")) \
                    if prev.get("modified") else None
                cm = modified or datetime.min.replace(
                    tzinfo=timezone.utc)
                if pm is not None and cm > pm:
                    by_id[oid] = obj  # the newer version is used
        elif oid:
            all_ids.add(oid)

        # indicator
        if otype == "indicator":
            pattern = obj.get("pattern")
            ptype = obj.get("pattern_type")
            if not isinstance(pattern, str) or not pattern:
                findings.append(_finding("indicator-no-pattern", "high",
                                         path, oid,
                                         "indicator without a pattern"))
            else:
                if ptype == "stix" and not minimal_pattern_check(pattern):
                    findings.append(_finding("pattern-malformed", "high",
                                             path, oid,
                                             f"pattern failed the minimal "
                                             f"grammar: {pattern[:80]}"))
                if ptype == "stix":
                    iocs.extend(extract_iocs(pattern, oid,
                                             str(obj.get("name") or "")))
            vf = parse_ts(str(obj.get("valid_from") or ""))
            if vf is None:
                findings.append(_finding("indicator-no-valid-from",
                                         "medium", path, oid,
                                         "indicator without valid_from"))
            vu = parse_ts(str(obj.get("valid_until") or ""))
            if vu and vf and vu <= vf:
                findings.append(_finding("valid-until-before-from",
                                         "medium", path, oid,
                                         "valid_until <= valid_from"))
    # relationship references
    for obj in objs:
        if not isinstance(obj, dict) or obj.get("type") != "relationship":
            continue
        for ref_key in ("source_ref", "target_ref"):
            ref = obj.get(ref_key)
            if not isinstance(ref, str) or not ref:
                findings.append(_finding("relationship-no-ref", "medium",
                                         path, str(obj.get("id")),
                                         f"missing {ref_key}"))
                continue
            if ref not in all_ids:
                findings.append(_finding(
                    "ref-dangling", "medium", path,
                    str(obj.get("id")),
                    f"{ref_key}='{ref}' is not in the bundle "
                    f"(may be legitimate for a cross-bundle reference — "
                    f"a lead, not certainly broken)"))
    meta["stale_versions"] = stale
    meta["iocs_extracted"] = len(iocs)
    meta["problems"] = len(findings)
    return findings, iocs, meta


def _finding(code: str, severity: str, path: Path, target: str,
             desc: str) -> dict:
    return make_finding(
        tool="stix_bundle_audit",
        title=f"stix {code}",
        severity=severity,
        description=desc + " — STIX 2.1 non-compliance is counted "
                    "explicitly (fail-closed), never treated as "
                    "valid.",
        recommendation="Fix the object/bundle producer; non-compliant feeds "
                       "can make SIEMs/TIPs read less.",
        file_path=str(path),
        param=target or None,
        status="confirmed",
        evidence_kind="artifact-parse",
        poc=f"{code}: {desc[:120]}",
        confidence=0.9,
        finding_class="weakness",
        extra={"code": code},
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="STIX 2.1 bundle validation + IOC extraction (offline)")
    ap.add_argument("--bundle", required=True,
                    help="comma-separated bundle JSON files")
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args(argv)

    paths: list[Path] = []
    for part in args.bundle.split(","):
        part = part.strip()
        if part:
            p = Path(part)
            if not p.is_file():
                print(f"[stix_bundle_audit] file not found: {part}",
                      file=sys.stderr)
                return 2
            paths.append(p)

    all_findings: list[dict] = []
    all_iocs: list[dict] = []
    metas: list[dict] = []
    for p in paths:
        try:
            f, iocs, meta = audit_bundle(p)
        except SystemExit:
            print(f"[stix_bundle_audit] {p} is not a valid STIX JSON "
                  "bundle (fail-closed)", file=sys.stderr)
            return 2
        all_findings.extend(f)
        all_iocs.extend(iocs)
        metas.append(meta)

    meta = {
        "schema": SCHEMA,
        "bundles": metas,
        "iocs": all_iocs,
        "iocs_total": len(all_iocs),
        "note": "pattern grammar = minimalist (not a full STIX "
                "Patterning parser); TAXII transport = ops (not "
                "ported)",
    }
    write_findings(args.out, all_findings, meta)
    if all_findings:
        print(f"[stix_bundle_audit] {len(all_findings)} non-compliance issues "
              f"({len(all_iocs)} IOCs extracted) -> {args.out}")
        return 1
    print(f"[stix_bundle_audit] {len(metas)} bundle valid "
          f"({len(all_iocs)} IOCs extracted) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
