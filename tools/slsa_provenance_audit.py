"""[SAFETY: read-only] slsa_provenance_audit — OFFLINE audit of in-toto/SLSA
provenance documents: statement/DSSE structure, subject digest binding
vs real artifacts, and builder/source identity policy. ZERO network.

Checks (deterministic, all from published specifications):
  1. structure: DSSE envelope (b64 payload + payloadType + signatures)
     OR a plain in-toto Statement (_type, subject[], predicateType,
     predicate); JSONL = one document per line (GitHub
     artifact attestations);
  2. predicateType of the SLSA provenance family (slsa.dev/provenance/v0.1
     /v0.2/v1.0 or legacy cosign 'slsaprovenance*'); anything else = error
     (fail-closed, not guessed);
  3. SUBJECT BINDING: the sha256 of the real artifact is COMPUTED LOCALLY from the file
     and must appear in subject[].digest; mismatch = a high finding
     (artifact != provenance claim — the core of T1195 detection);
  4. content extraction: v0.2 (builder.id, buildType, invocation
     .configSource, materials, metadata) / v1.0 (buildDefinition
     .externalParameters, runDetails.builder.id, resolvedDependencies)
     — externalParameters are NOT dumped raw (they may contain sensitive
     workflow inputs); only recognised source fields are extracted;
  5. policy (--policy JSON): source_uri (scheme/.git/trailing slash
     normalisation), exact builder_id OR builder_id_prefix —
     matched/mismatched/unresolvable per field;
  6. SLSA Build levels L1-L3 = a PRODUCER claim, not a document property —
     signature status is presented as is (an envelope without
     signatures = medium finding 'no_signatures'; signatures present do NOT
     mean valid without live verification).

Fail-closed:
  - provenance file missing / >32 MB / broken JSON-b64 / _type not
    Statement / foreign predicateType / subject without digest{} -> entry
    error;
  - artifact missing / >32 MB -> exit 2;
  - broken policy JSON / unknown field / empty value -> exit 2
    (typo-protection);
  - artifact matches NOT ONE subject -> a high finding per document;
  - --fail-on mismatch|policy|signature|any -> exit 1.

Usage:
  python tools/slsa_provenance_audit.py --provenance a.intoto.jsonl \
      --artifact ./mybin --policy policy.json --out results.json
  python tools/slsa_provenance_audit.py --provenance b.json \
      --artifact a.tar.gz --artifact name2=b.tar.gz --fail-on any
Exit: 0 done; 1 findings >= --fail-on; 2 input error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

SCHEMA = "secai.slsa-provenance-audit/1"
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_MATERIALS = 20
MAX_SUBJECTS = 64

STATEMENT_TYPES = (
    "https://in-toto.io/Statement/v0.1",
    "https://in-toto.io/Statement/v1",
    "https://in-toto.io/Statement/v1.0",
    "https://in-toto.io/Statement/v1.1",
)
SLSA_PREDICATE_MARKERS = (
    "https://slsa.dev/provenance/v0.1",
    "https://slsa.dev/provenance/v0.2",
    "https://slsa.dev/provenance/v1",
)
LEGACY_PREDICATES = ("slsaprovenance", "slsaprovenance0.2",
                     "slsaprovenance1")
DSSE_PAYLOAD_TYPES = ("https://in-toto.io/Statement/v1",
                      "https://in-toto.io/Statement/v0.1",
                      "application/vnd.in-toto+json")

POLICY_FIELDS = ("source_uri", "builder_id", "builder_id_prefix")

FAIL_ON_MAP = {
    "signature": ("medium", "high"),
    "policy": ("high",),
    "mismatch": ("high",),
    "any": ("medium", "high"),
}


def normalize_source_uri(uri: str) -> str:
    """Normalise a source-uri: drop the 'git+' prefix (slsa-github-generator
    configSource pattern), common schemes, '.git' suffix, '@refs/...' ref,
    trailing slash — host:repo is compared as is after that."""
    text = (uri or "").strip()
    if text.startswith("git+"):
        text = text[len("git+"):]
    for scheme in ("https://", "http://", "git://", "ssh://"):
        if text.startswith(scheme):
            text = text[len(scheme):]
            break
    if text.endswith(".git"):
        text = text[:-4]
    # v0.2 configSource.uri commonly includes a ref:
    # repo@refs/tags/v2.6.0 — drop from '@refs/' (not user-info:
    # the ssh://user@host pattern does not contain '@refs/')
    marker = text.find("@refs/")
    if marker != -1:
        text = text[:marker]
    return text.rstrip("/")


def is_slsa_predicate(ptype: object) -> bool:
    text = str(ptype or "").strip()
    if text.startswith(SLSA_PREDICATE_MARKERS):
        return True
    return text in LEGACY_PREDICATES


def extract_provenance(predicate: dict, version: str) -> dict:
    """Extract source/builder/materials fields from a v0.2 or
    v1.0 predicate (builder-specific beyond that -> None with a note)."""
    out: dict = {"predicate_version": version}
    if version == "v0.2":
        builder = predicate.get("builder")
        out["builder_id"] = (builder or {}).get("id") if isinstance(
            builder, dict) else None
        out["build_type"] = predicate.get("buildType")
        invocation = predicate.get("invocation") or {}
        config = invocation.get("configSource") or {}
        out["source_uri"] = config.get("uri") if isinstance(
            config, dict) else None
        metadata = predicate.get("metadata") or {}
        out["started_on"] = metadata.get("buildStartedOn")
        out["finished_on"] = metadata.get("buildFinishedOn")
        materials = predicate.get("materials") or []
        out["materials"] = [
            {"uri": m.get("uri"), "digest": m.get("digest")}
            for m in materials[:MAX_MATERIALS] if isinstance(m, dict)
        ]
        out["materials_total"] = len(materials)
    elif version == "v1.0":
        build_def = predicate.get("buildDefinition") or {}
        out["build_type"] = build_def.get("buildType")
        ext = build_def.get("externalParameters")
        ext = ext if isinstance(ext, dict) else {}
        # externalParameters are NOT dumped raw (they may contain sensitive
        # workflow inputs) — only recognised source fields
        out["source_uri"] = next(
            (ext[k] for k in ("repository", "sourceUri", "source_uri",
                              "repo_url") if isinstance(ext.get(k), str)),
            None)
        out["source_resolved"] = "recognized-field" if out[
            "source_uri"] else "builder-specific-not-recognized"
        run = predicate.get("runDetails") or {}
        builder = run.get("builder") or {}
        out["builder_id"] = builder.get("id") if isinstance(
            builder, dict) else None
        meta = run.get("metadata") or {}
        out["started_on"] = meta.get("startedOn")
        out["finished_on"] = meta.get("finishedOn")
        deps = build_def.get("resolvedDependencies") or []
        out["materials"] = [
            {"uri": m.get("uri"), "digest": m.get("digest")}
            for m in deps[:MAX_MATERIALS] if isinstance(m, dict)
        ]
        out["materials_total"] = len(deps)
    else:  # v0.1 — old schema, unstable fields; structure only
        out["builder_id"] = None
        out["build_type"] = predicate.get("buildType")
        out["source_uri"] = None
        out["source_resolved"] = "v0.1-not-extracted"
        out["materials"] = []
        out["materials_total"] = 0
    return out


def file_digests(path: Path) -> dict:
    """sha256 + sha512 of an artifact file, streaming (never read whole)."""
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            sha256.update(chunk)
            sha512.update(chunk)
    return {"sha256": sha256.hexdigest(), "sha512": sha512.hexdigest()}


def parse_policy(raw: object) -> dict:
    """Validate the policy: known fields, non-empty string values —
    a typo = ValueError (exit 2), not a silently empty policy."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or not raw:
        raise ValueError("policy must be an object with at least one field "
                         f"from {POLICY_FIELDS}")
    unknown = set(raw) - set(POLICY_FIELDS)
    if unknown:
        raise ValueError(f"unknown policy field: {sorted(unknown)} "
                         f"(valid: {POLICY_FIELDS})")
    policy: dict = {}
    for field in POLICY_FIELDS:
        val = raw.get(field)
        if val is None:
            continue
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"policy.{field} must be a non-empty string")
        policy[field] = val.strip()
    if not policy:
        raise ValueError("policy has no effective field")
    return policy


def check_policy(policy: dict, source_uri: object,
                 builder_id: object) -> list:
    """Policy values vs document content -> matched/mismatched/
    unresolvable per field (unresolvable = the policy field exists but
    the document does not provide it — fail-closed, not a silent pass)."""
    checks: list[dict] = []
    if "source_uri" in policy:
        if not source_uri:
            checks.append({"field": "source_uri",
                           "expected": policy["source_uri"],
                           "found": None,
                           "result": "unresolvable"})
        else:
            match = (normalize_source_uri(str(source_uri)) ==
                     normalize_source_uri(policy["source_uri"]))
            checks.append({"field": "source_uri",
                           "expected": policy["source_uri"],
                           "found": str(source_uri),
                           "result": "matched" if match
                           else "mismatched"})
    if "builder_id" in policy:
        if not builder_id:
            checks.append({"field": "builder_id",
                           "expected": policy["builder_id"],
                           "found": None,
                           "result": "unresolvable"})
        else:
            checks.append({"field": "builder_id",
                           "expected": policy["builder_id"],
                           "found": str(builder_id),
                           "result": "matched" if str(builder_id) ==
                           policy["builder_id"] else "mismatched"})
    if "builder_id_prefix" in policy:
        if not builder_id:
            checks.append({"field": "builder_id_prefix", "expected":
                           policy["builder_id_prefix"], "found": None,
                           "result": "unresolvable"})
        else:
            checks.append({"field": "builder_id_prefix",
                           "expected": policy["builder_id_prefix"],
                           "found": str(builder_id),
                           "result": "matched" if str(builder_id).
                           startswith(policy["builder_id_prefix"])
                           else "mismatched"})
    return checks


def parse_documents(path: Path) -> list:
    """Read a provenance file -> list of documents; JSONL = one per line.
    DSSE envelope payloads are decoded WITHOUT signature verification.
    Structural errors = ValueError."""
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"provenance too large (> {MAX_FILE_BYTES}"
                         " b)")
    text = raw.decode("utf-8-sig", errors="replace")
    docs: list = []
    lines = text.splitlines()
    if not any(line.strip() for line in lines):
        raise ValueError("provenance empty")
    for idx, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"line {idx}: broken JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"line {idx}: not a JSON object")
        if "payload" in obj:
            payload_b64 = obj.get("payload")
            if not isinstance(payload_b64, str) or not payload_b64:
                raise ValueError(f"line {idx}: envelope without payload")
            try:
                payload = base64.b64decode(payload_b64, validate=True)
            except Exception as exc:
                raise ValueError(f"line {idx}: broken base64 payload: "
                                 f"{exc}") from exc
            try:
                statement = json.loads(payload.decode("utf-8"))
            except ValueError as exc:
                raise ValueError(f"line {idx}: payload is not JSON: "
                                 f"{exc}") from exc
            sigs = obj.get("signatures")
            sig_count = len(sigs) if isinstance(sigs, list) else 0
            docs.append({"line": idx, "envelope": True,
                         "payload_type": obj.get("payloadType"),
                         "signatures": sig_count,
                         "statement": statement})
        else:
            docs.append({"line": idx, "envelope": False,
                         "payload_type": None, "signatures": 0,
                         "statement": obj})
    return docs


def audit_statement(statement: object, digests: dict, policy: dict,
                    explicit_names: list) -> dict:
    """Audit ONE in-toto statement: structure, predicate, subject
    binding, extraction, policy, findings. ValueError = wrong
    input (fail-closed per document)."""
    if not isinstance(statement, dict):
        raise ValueError("statement is not an object")
    stype = statement.get("_type") or statement.get("type")
    if stype not in STATEMENT_TYPES:
        raise ValueError(f"_type is not an in-toto Statement: {stype!r}")
    ptype = statement.get("predicateType")
    if not is_slsa_predicate(ptype):
        raise ValueError(f"predicateType is not of the SLSA provenance "
                         f"family: {ptype!r}")
    if str(ptype).endswith("/v1") or str(ptype).endswith("/v1.0"):
        version = "v1.0"
    elif str(ptype).endswith("/v0.2"):
        version = "v0.2"
    elif str(ptype).endswith("/v0.1"):
        version = "v0.1"
    else:  # legacy cosign ('slsaprovenance' etc.) = v0.2 shape
        version = "v0.2"
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise ValueError("predicate is not an object")
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not subjects:
        raise ValueError("statement without subject[]")
    if len(subjects) > MAX_SUBJECTS:
        raise ValueError(f"too many subject[] entries (> {MAX_SUBJECTS})")
    for subj in subjects:
        if not isinstance(subj, dict) or not isinstance(
                subj.get("digest"), dict) or not subj["digest"]:
            raise ValueError("subject without digest{}")

    findings: list[dict] = []
    matched = 0
    subject_digests = {str(s["digest"].get("sha256") or "").lower()
                       for s in subjects}
    if digests:
        for name, dig in digests.items():
            hit = dig["sha256"].lower() in subject_digests
            if hit:
                matched += 1
            else:
                findings.append({
                    "level": "high", "class": "subject_digest_mismatch",
                    "detail": f"artifact {name} (sha256 {dig['sha256']}"
                              ") is not in the document's subject[] — "
                              "the artifact is not this provenance's claim "
                              "(T1195)",
                })
    else:
        findings.append({
            "level": "medium", "class": "no_artifact_checked",
            "detail": "no --artifact: subject binding NOT "
                      "assessed — audit covers structure + policy only",
        })

    extracted = extract_provenance(predicate, version)
    policy_checks = check_policy(policy, extracted.get("source_uri"),
                                 extracted.get("builder_id"))
    for chk in policy_checks:
        if chk["result"] == "mismatched":
            findings.append({
                "level": "high", "class": "policy_mismatch",
                "detail": f"policy {chk['field']}: expected "
                          f"{chk['expected']!r}, the document contains "
                          f"{chk['found']!r}",
            })
        elif chk["result"] == "unresolvable":
            findings.append({
                "level": "medium", "class": "policy_unresolvable",
                "detail": f"policy {chk['field']} cannot be assessed "
                          "— the document does not provide that field "
                          "(schema/builder-specific)",
            })

    subject_names = sorted({str(s.get("name") or "") for s in subjects
                            if isinstance(s, dict)})
    if explicit_names:
        findings.append({
            "level": "info", "class": "subject_names",
            "detail": f"subject names: {subject_names}",
        })
        for name in explicit_names:
            if name not in subject_names:
                findings.append({
                    "level": "low", "class": "subject_name_not_found",
                    "detail": f"explicit artifact name {name!r} is not "
                              "in subject[] (digest still matches = "
                              "probably a distribution rename)",
                })
    return {
        "predicate_type": str(ptype),
        "subject_count": len(subjects),
        "subject_names": subject_names,
        "bindings_checked": len(digests),
        "bindings_matched": matched,
        "provenance": extracted,
        "policy_checks": policy_checks,
        "findings": findings,
    }


def evaluate_doc(doc: dict, digests: dict, policy: dict,
                 explicit_names: list) -> dict:
    """One document -> audit result + signature status stated
    honestly (never claimed as verified)."""
    result = audit_statement(doc["statement"], digests, policy,
                             explicit_names)
    if doc["envelope"]:
        sig = {"envelope": True, "signature_count": doc["signatures"],
               "payload_type": doc.get("payload_type")}
        if doc["signatures"] == 0:
            sig["status"] = ("envelope WITHOUT signatures — provenance "
                             "not authenticated")
            result["findings"].append({
                "level": "medium", "class": "no_signatures",
                "detail": "DSSE envelope without signatures[] — anyone "
                          "can write provenance like this",
            })
        else:
            sig["status"] = ("signatures PRESENT but NOT verified "
                             "cryptographically here (offline, no "
                             "Rekor/Fulcio) — an authenticity decision "
                             "needs live cosign/slsa-verifier")
    else:
        sig = {"envelope": False, "signature_count": 0,
               "status": ("plain statement without an envelope — no "
                          "signing evidence; provenance like "
                          "this indicates at most SLSA L1 (exists, "
                          "unsigned/forgeable)")}
        result["findings"].append({
            "level": "medium", "class": "unsigned_statement",
            "detail": "statement without a DSSE envelope/signature — "
                      "open to forgery by anyone",
        })
    if doc.get("payload_type") is not None and doc[
            "payload_type"] not in DSSE_PAYLOAD_TYPES:
        result["findings"].append({
            "level": "info", "class": "unusual_payload_type",
            "detail": f"non-standard payloadType: "
                      f"{doc['payload_type']!r} (accepted, recorded)",
        })
    result["signature"] = sig
    return result


def assess_documents(docs: list, digests: dict, policy: dict,
                     explicit_names: list) -> dict:
    """Audit every document; defective documents go to errors (fail-closed
    per document, the rest are still assessed)."""
    audited: list[dict] = []
    errors: list[str] = []
    for doc in docs:
        try:
            row = evaluate_doc(doc, digests, policy, explicit_names)
            row["line"] = doc["line"]
            audited.append(row)
        except ValueError as exc:
            errors.append(f"line {doc['line']}: {exc}")
    return {"audited": audited, "errors": errors}


def _parse_args(argv: "list[str] | None" = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="slsa_provenance_audit — offline audit of in-toto/SLSA "
                    "provenance documents: subject digest binding vs "
                    "real artifacts + builder/source policy (read-"
                    "only, zero network; signatures are NOT verified "
                    "cryptographically — that is cosign/slsa-verifier's domain).")
    ap.add_argument("--provenance", required=True,
                    help="file provenance: .intoto.jsonl (DSSE per "
                         "line) or a plain JSON statement")
    ap.add_argument("--artifact", action="append", default=[],
                    metavar="[NAME=]PATH",
                    help="real artifact file (sha256 computed "
                         "locally; repeatable; NAME= to assert "
                         "the subject name)")
    ap.add_argument("--policy",
                    help="JSON policy {source_uri, builder_id, "
                         "builder_id_prefix}")
    ap.add_argument("--fail-on",
                    choices=("mismatch", "policy", "signature", "any"),
                    help="exit 1 when there is a finding of that class (any = "
                         "medium+)")
    ap.add_argument("--out", help="write the JSON result to a file")
    return ap.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    args = _parse_args(argv)
    try:
        policy = parse_policy(
            json.loads(Path(args.policy).read_text(encoding="utf-8"))
            if args.policy else None)
    except (OSError, ValueError) as exc:
        print(f"[slsa-prov] failed: policy: {exc}", file=sys.stderr)
        return 2

    artifacts: dict[str, tuple[Path, dict]] = {}
    try:
        for spec in args.artifact:
            if "=" in spec:
                left, right = spec.split("=", 1)
                name = left.strip()
                if not name:
                    raise ValueError(f"--artifact {spec!r}: empty name")
                path = Path(right)
            else:
                name, path = Path(spec).name, Path(spec)
            if not path.exists():
                raise ValueError(f"--artifact {name}: file not found: "
                                 f"{path}")
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError(f"--artifact {name}: too large "
                                 f"(> {MAX_FILE_BYTES} b)")
            artifacts[name] = (path, file_digests(path))
        docs = parse_documents(Path(args.provenance))
    except (OSError, ValueError) as exc:
        print(f"[slsa-prov] failed: {exc}", file=sys.stderr)
        return 2

    explicit_names = [spec.split("=", 1)[0].strip()
                      for spec in args.artifact if "=" in spec]
    digests = {name: dig for name, (_, dig) in artifacts.items()}
    result = assess_documents(docs, digests, policy, explicit_names)
    all_findings = [(doc, f) for doc in result["audited"]
                    for f in doc["findings"]]
    by_class: dict[str, int] = {}
    for _, f in all_findings:
        by_class[f["class"]] = by_class.get(f["class"], 0) + 1
    out = {
        "schema": SCHEMA,
        "provenance": args.provenance,
        "artifacts": {name: {"sha256": dig["sha256"],
                             "size_bytes": path.stat().st_size}
                      for name, (path, dig) in artifacts.items()},
        "policy": policy,
        "summary": {
            "documents": len(result["audited"]),
            "errors": len(result["errors"]),
            "findings_by_class": by_class,
            "signature_note": "signatures are NOT verified here "
                              "(offline) — an authenticity decision needs "
                              "cosign/slsa-verifier live; level SLSA "
                              "L1-L3 = a producer claim, not a document "
                              "property",
        },
        "documents": result["audited"],
        "errors": result["errors"],
        "note": "subject binding computed from real artifacts; "
                "externalParameters not dumped raw; signature "
                "status stated honestly per document.",
    }
    rendered = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    s = out["summary"]
    print(f"[slsa-prov] {s['documents']} documents audited "
          f"(artifacts={len(artifacts)}, "
          f"policy={'yes' if policy else 'no'}); "
          f"findings={sum(by_class.values())}; error={s['errors']}")
    for doc in result["audited"]:
        print(f"  [line {doc['line']}] predicate="
              f"{doc['predicate_type']} binding="
              f"{doc['bindings_matched']}/{doc['bindings_checked']} "
              f"policy={len(doc['policy_checks'])} checks")
        for f in doc["findings"]:
            print(f"    [{f['level']:6}] {f['class']}: {f['detail']}")
        sig = doc.get("signature") or {}
        if sig.get("status"):
            print(f"    [signature] {sig['status']}")
    if result["errors"]:
        for e in result["errors"][:10]:
            print(f"  [error   ] {e}")
    if args.fail_on:
        wanted = FAIL_ON_MAP[args.fail_on]
        if any(f["level"] in wanted for _, f in all_findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
