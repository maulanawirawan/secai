r"""[SAFETY: read-only] openapi_spec_audit — OFFLINE security audit of
OpenAPI 3.x (JSON) documents for request/response schema anti-patterns. NO
network.

Input -> mechanism -> output:
  - Input : OpenAPI 3.x JSON document (not YAML — shadow_api_diff precedent;
            YAML needs a non-stdlib dependency).
  - Mechanism: container validation (fail-closed) -> resolve internal $ref ->
            walk paths -> operations -> requestBody/responses ->
            evaluate anti-patterns per schema (request side strict, response side
            documentation).
  - Output: findings {check, severity, pointer, message} + summary + notes.

Checks (every verdict = LEAD — a spec anti-pattern is not proof of exploitation):
  no-auth-defined       (high)  : no securitySchemes AND no global/operation
                                  security — API with no declared auth
                                  mechanism.
  op-no-security        (high)  : operation without its own security while
                                  global security is empty.
  password-no-tls       (high)  : format:password in a request schema while
                                  a non-local http:// server URL exists —
                                  credentials over plaintext.
  server-url-http       (medium): server URL is not https (localhost/
                                  127.0.0.1/::1/*.local filtered -> notes).
  req-additional-props  (medium): requestBody object with explicit
                                  additionalProperties: true —
                                  mass assignment (OWASP API6).
  req-additional-deflt  (info)  : requestBody object with properties but no
                                  additionalProperties (default JSON Schema
                                  = true) — soft version of the check above.
  req-string-nomax      (medium): request string without maxLength (DoS);
                                  strings with an implicitly validating format
                                  (date/date-time/uuid/email/ipv4/ipv6/
                                  binary/byte) or enum/const are filtered out.
  req-read-only         (medium): readOnly:true property reaches the
                                  requestBody — the server is expected to
                                  ignore it, the client can send it.
  req-string-nopattern  (info)  : request string without pattern (injection
                                  surface; same filter as nomax).
  req-fixedvocab-noenum (info)  : property with a fixed-vocabulary name
                                  (status/type/kind/state/category/role/
                                  currency/country/level/tier/unit) without
                                  enum/const — heuristic lead, not certain.
  resp-error-noschema   (info)  : 4xx/5xx response without content/schema —
                                  undocumented error shape (leaks
                                  internal structure on panic).

Fail-closed:
  - not JSON / openapi not 3.x / paths empty-or-not-an-object -> exit 2.
  - external $ref (not #/...) is not resolved -> counted in summary +
    notes (not used as the basis for "clean" on unseen branches,
    but the spec is still partially audited — unresolved branches are recorded).
  - the localhost filter is stated in notes, not silent.

Exit: 0 clean; 1 findings >= --fail-on (default info, following
yara_rule_lint/ids_rule_lint); 2 invalid input.

Usage:
  python tools/openapi_spec_audit.py --spec openapi.json
  python tools/openapi_spec_audit.py --spec openapi.json --json results.json \
      --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}
MAX_DEPTH_DEFAULT = 6
# string formats with implicit validation -> pattern/maxLength not required
IMPLICIT_FORMATS = {"date", "date-time", "time", "uuid", "email", "hostname",
                    "ipv4", "ipv6", "binary", "byte", "uri", "uri-reference"}
# property names that are usually a closed vocabulary (fixed-vocab heuristic)
FIXED_VOCAB_TOKENS = ("status", "type", "kind", "state", "category", "role",
                      "currency", "country", "level", "tier", "unit")
LOCAL_HOST_TOKENS = ("localhost", "127.0.0.1", "0.0.0.0", "::1", ".local",
                     "host.docker.internal")


def _is_http_local(url: str) -> bool:
    low = url.lower()
    return any(tok in low for tok in LOCAL_HOST_TOKENS)


def resolve_ref(doc: dict, ref: str) -> "dict | None":
    """Resolve internal $ref '#/a/b/c' -> sub-document. External -> None."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node: object = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node if isinstance(node, dict) else None


def _deref(schema: object, doc: dict, seen: set[str]) -> "tuple[dict | None, str | None]":
    """Bind $ref (with a cycle guard) -> (bound schema, raw ref)."""
    if not isinstance(schema, dict):
        return None, None
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return None, ref  # cycle — do not repeat
        target = resolve_ref(doc, ref)
        if target is None:
            return None, ref  # external / dead pointer
        return target, ref
    return schema, None


def _schema_pointer(section: str, path_key: str, op: str, media: str,
                    suffix: str = "") -> str:
    base = f"#/paths/{path_key}/{op}/{section}"
    if media:
        base += f"/content/{media}/schema"
    return base + (f"/{suffix}" if suffix else "")


def _audit_string_schema(sch: dict, pointer: str, findings: list[dict]) -> None:
    """Request string anti-patterns: missing maxLength/pattern (format filter)."""
    if sch.get("type") != "string" and "maxLength" not in sch and "pattern" not in sch:
        return  # not a string contract — outside this check's domain
    fmt = sch.get("format")
    has_enum = "enum" in sch or "const" in sch
    implicit = isinstance(fmt, str) and fmt in IMPLICIT_FORMATS
    if implicit or has_enum:
        return
    if "maxLength" not in sch:
        findings.append({
            "check": "req-string-nomax", "severity": "medium",
            "pointer": pointer,
            "message": "request string without maxLength (unbounded payload "
                       "-> parser DoS); add a realistic limit",
        })
    if "pattern" not in sch:
        findings.append({
            "check": "req-string-nopattern", "severity": "info",
            "pointer": pointer,
            "message": "request string without pattern — injection surface "
                       "unbounded in the contract",
        })


def _audit_fixed_vocab(props: dict, pointer: str,
                       findings: list[dict]) -> None:
    for name, sub in props.items():
        if not isinstance(sub, dict):
            continue
        low = name.lower()
        if not any(tok in low for tok in FIXED_VOCAB_TOKENS):
            continue
        if "enum" in sub or "const" in sub:
            continue
        findings.append({
            "check": "req-fixedvocab-noenum", "severity": "info",
            "pointer": f"{pointer}/properties/{name}",
            "message": f"property '{name}' holds a closed vocabulary "
                       "(name heuristic) without enum/const — unexpected "
                       "values can pass validation",
        })


def _audit_request_schema(sch: dict, doc: dict, pointer: str,
                          findings: list[dict], notes: list[str],
                          depth: int, seen: set[str]) -> None:
    """Request-side anti-patterns: addlProps, maxLength/pattern, readOnly."""
    if depth > MAX_DEPTH_DEFAULT:
        notes.append(f"maximum depth exceeded at {pointer} (>= "
                     f"{MAX_DEPTH_DEFAULT})")
        return
    target, ref = _deref(sch, doc, seen)
    if target is None:
        if ref is not None:
            notes.append(f"$ref not resolved: {ref} (at {pointer})")
        return
    if ref:
        seen.add(ref)

    if target.get("type") == "object":
        if target.get("additionalProperties") is True:
            findings.append({
                "check": "req-additional-props", "severity": "medium",
                "pointer": pointer,
                "message": "explicit additionalProperties: true on the request "
                           "body — mass assignment (OWASP API6); set false",
            })
        elif target.get("additionalProperties") is None \
                and isinstance(target.get("properties"), dict) \
                and target.get("properties"):
            if depth == 0:
                findings.append({
                    "check": "req-additional-deflt", "severity": "info",
                    "pointer": pointer,
                    "message": "request body object without additionalProperties "
                               "(JSON Schema default = true) — foreign keys "
                               "accepted silently",
                })
        props = target.get("properties")
        if isinstance(props, dict):
            _audit_fixed_vocab(props, pointer, findings)
            for name, sub in props.items():
                if isinstance(sub, dict) and sub.get("readOnly") is True:
                    findings.append({
                        "check": "req-read-only", "severity": "medium",
                        "pointer": f"{pointer}/properties/{name}",
                        "message": f"readOnly property '{name}' declared "
                                   "in the request body — the server is expected "
                                   "to ignore it; remove it from the request schema",
                    })
        for name, sub in props.items() if isinstance(props, dict) else []:
            # strings are checked via recursion (else-branch) — not directly
            # here as well, or findings are emitted twice
            _audit_request_schema(sub, doc, f"{pointer}/properties/{name}",
                                  findings, notes, depth + 1, seen)
        items = target.get("additionalProperties")
        if isinstance(items, dict):  # map-style object
            _audit_request_schema(items, doc, f"{pointer}/additionalProperties",
                                  findings, notes, depth + 1, seen)
    elif target.get("type") == "array":
        _audit_request_schema(target.get("items"), doc,
                              f"{pointer}/items", findings, notes,
                              depth + 1, seen)
    else:
        _audit_string_schema(target, pointer, findings)
    if ref:
        seen.discard(ref)


def _has_password_format(sch: object, doc: dict, seen: set[str],
                         depth: int = 0) -> bool:
    if depth > MAX_DEPTH_DEFAULT or not isinstance(sch, dict):
        return False
    if sch.get("format") == "password":
        return True
    ref = sch.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return False
        target = resolve_ref(doc, ref)
        if target is None:
            return False
        seen.add(ref)
        try:
            return _has_password_format(target, doc, seen, depth + 1)
        finally:
            seen.discard(ref)
    for sub in list(sch.get("properties", {}).values()) + [sch.get("items")]:
        if isinstance(sub, dict) and _has_password_format(sub, doc, seen,
                                                          depth + 1):
            return True
    return False


def _walk_operations(doc: dict) -> "list[tuple[str, str, dict]]":
    """[(path_key, method, op)] — method from the OpenAPI operation list."""
    out: "list[tuple[str, str, dict]]" = []
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return out
    for path_key, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() in {"get", "post", "put", "patch", "delete",
                                  "head", "options", "trace"} \
                    and isinstance(op, dict):
                out.append((path_key, method.lower(), op))
    return out


def audit_spec(doc: dict) -> "tuple[list[dict], dict, list[str]]":
    """Audit one OpenAPI document -> (findings, summary, notes). Fail-closed:
    raise ValueError when the container is invalid."""
    version = doc.get("openapi")
    if not isinstance(version, str) or not version.startswith("3."):
        raise ValueError(f"openapi version not supported: {version!r} "
                         "(needs 3.x; YAML is outside stdlib scope — "
                         "convert to JSON first)")
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ValueError("field 'paths' empty/not an object — a spec without "
                         "endpoints cannot be assessed")

    findings: list[dict] = []
    notes: list[str] = []
    servers = doc.get("servers") if isinstance(doc.get("servers"), list) else []
    http_servers: list[str] = []
    for srv in servers:
        url = srv.get("url") if isinstance(srv, dict) else None
        if isinstance(url, str) and url.lower().startswith("http://"):
            if _is_http_local(url):
                notes.append(f"local http server filtered: {url}")
            else:
                http_servers.append(url)
                findings.append({
                    "check": "server-url-http", "severity": "medium",
                    "pointer": "#/servers",
                    "message": f"server URL http:// non-local: {url} — "
                               "API traffic without TLS",
                })

    security_schemes = doc.get("components", {}) if isinstance(
        doc.get("components"), dict) else {}
    has_schemes = isinstance(security_schemes.get("securitySchemes"), dict) \
        and bool(security_schemes.get("securitySchemes"))
    global_security = doc.get("security")

    ops = _walk_operations(doc)
    n_req = 0
    n_resp_err = 0
    n_resp_err_noschema = 0
    for path_key, method, op in ops:
        op_security = op.get("security")
        if op_security is None and not global_security and not has_schemes:
            findings.append({
                "check": "no-auth-defined", "severity": "high",
                "pointer": f"#/paths/{path_key}/{method}",
                "message": "no securitySchemes, global security "
                           "or operation security — API with no declared "
                           "auth",
            })
        elif op_security is None and not global_security:
            findings.append({
                "check": "op-no-security", "severity": "high",
                "pointer": f"#/paths/{path_key}/{method}",
                "message": "operation without its own security while "
                           "securitySchemes are declared — auth not "
                           "enforced on this operation",
            })

        req_body = op.get("requestBody")
        if isinstance(req_body, dict):
            content = req_body.get("content")
            if isinstance(content, dict):
                for media, media_obj in content.items():
                    schema = media_obj.get("schema") \
                        if isinstance(media_obj, dict) else None
                    if not isinstance(schema, dict):
                        continue
                    n_req += 1
                    pointer = _schema_pointer("requestBody", path_key,
                                              method, str(media))
                    _audit_request_schema(schema, doc, pointer, findings,
                                          notes, 0, set())
                    if http_servers and _has_password_format(schema, doc,
                                                             set()):
                        findings.append({
                            "check": "password-no-tls", "severity": "high",
                            "pointer": pointer,
                            "message": "format:password di request body "
                                       "while a non-local http:// server "
                                       "is declared — credentials over "
                                       "plaintext",
                        })

        responses = op.get("responses")
        if isinstance(responses, dict):
            for code, resp in responses.items():
                code_str = str(code)
                is_error = (code_str.isdigit() and len(code_str) == 3
                            and code_str[0] in "45") \
                    or code_str in ("4XX", "5XX")
                if not is_error or not isinstance(resp, dict):
                    continue
                n_resp_err += 1
                content = resp.get("content")
                has_schema = False
                if isinstance(content, dict):
                    for media_obj in content.values():
                        if isinstance(media_obj, dict) \
                                and isinstance(media_obj.get("schema"), dict):
                            has_schema = True
                            break
                if not has_schema:
                    n_resp_err_noschema += 1
                    findings.append({
                        "check": "resp-error-noschema", "severity": "info",
                        "pointer": f"#/paths/{path_key}/{method}/responses/"
                                   f"{code_str}",
                        "message": f"error response {code_str} without schema — "
                                   "undocumented failure shape "
                                   "(internal structure can leak on panic)",
                    })

    # dedup guard: one finding per (check, pointer) — BEFORE summary,
    # so counts always match the emitted list
    deduped: list[dict] = []
    seen_keys: set[tuple[str, str]] = set()
    for f in findings:
        key = (f["check"], f["pointer"])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(f)
    findings = deduped

    summary = {
        "paths": len(paths),
        "operations": len(ops),
        "request_schemas": n_req,
        "error_responses": n_resp_err,
        "error_responses_noschema": n_resp_err_noschema,
        "http_servers": len(http_servers),
        "auth_schemes": bool(has_schemes),
        "high": sum(1 for x in findings if x["severity"] == "high"),
        "medium": sum(1 for x in findings if x["severity"] == "medium"),
        "info": sum(1 for x in findings if x["severity"] == "info"),
    }
    return findings, summary, notes


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="openapi_spec_audit — OFFLINE audit of security anti-patterns "
                    "in OpenAPI 3.x JSON documents (fail-closed; LEAD, not "
                    "proof of exploitation).")
    ap.add_argument("--spec", required=True, help="file OpenAPI 3.x JSON")
    ap.add_argument("--json", default=None,
                    help="write the JSON report to this path (in addition to stdout)")
    ap.add_argument("--fail-on", choices=sorted(SEV_ORDER), default="info",
                    help="minimum severity that triggers exit 1 "
                         "(default info, following yara_rule_lint)")
    args = ap.parse_args(argv)

    src = Path(args.spec)
    if not src.is_file():
        print(f"error: file not found: {src}", file=sys.stderr)
        return 2
    try:
        doc = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: invalid input: {exc}", file=sys.stderr)
        return 2
    if not isinstance(doc, dict):
        print("error: document is not a JSON object", file=sys.stderr)
        return 2
    try:
        findings, summary, notes = audit_spec(doc)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = {
        "source": str(src),
        "kind": "openapi-spec-audit",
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
    hit = any(SEV_ORDER[f["severity"]] >= threshold for f in findings)
    if hit:
        counted = [f for f in findings
                   if SEV_ORDER[f["severity"]] >= threshold]
        print(f"-- {len(counted)} findings >= {args.fail_on} "
              f"(high={summary['high']} medium={summary['medium']} "
              f"info={summary['info']})", file=sys.stderr)
    else:
        print("-- clean: no findings >= "
              f"{args.fail_on} ({len(findings)} info-level total)"
              if findings else "-- clean", file=sys.stderr)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
