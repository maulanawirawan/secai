"""[SAFETY: 1-request] GraphQL schema map — introspection inventory.

ONE introspection POST to the target GraphQL endpoint. Open
introspection leaks the whole API surface (types, fields, mutations) —
L0 inventory + L1 lead (CWE-200) when open. Fail-closed: a non-GraphQL
response / introspection disabled / error = L0 info, not a claim.

Usage:
  python skills/graphql_schema_map.py --url https://host/graphql --out f.json
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import not_assessed  # noqa: E402
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

INTROSPECTION_QUERY = (
    '{"query":"query IntrospectionMap { __schema { queryType { name } '
    'mutationType { name } types { kind name fields { name } } } }"}')


def fetch(url: str, query: str, timeout: float = 15.0):
    """ONE introspection POST. Returns (status, body) — an exception becomes
    (0, repr). Split out so tests can patch it."""
    req = urllib.request.Request(
        url, data=json.dumps({"query": query}).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", user_agent())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(64_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(64_000).decode("utf-8", "replace")
    except Exception as exc:
        return 0, repr(exc)[:200]


def audit(url: str) -> tuple[list[dict], dict]:
    status, body = fetch(url, INTROSPECTION_QUERY)
    meta = {"url": url, "requests": 1, "status": status}
    if not status:
        meta["introspection"] = None  # unknown
        return [not_assessed(
            "graphql-schema-map", f"Fetch failed on {url}", url,
            f"The endpoint did not answer ({body}), so it is unknown whether "
            "introspection is open.", "1-request")], meta
    try:
        doc = json.loads(body)
    except Exception:
        doc = None
    schema = None
    if isinstance(doc, dict) and isinstance(doc.get("data"), dict):
        schema = doc["data"].get("__schema")
    if not isinstance(schema, dict):
        # introspection disabled usually looks like: errors + null data
        rows = [make_finding(
            tool="graphql-schema-map", title=f"No introspection on {url}",
            severity="info",
            description="Introspection did not return __schema "
                        "(disabled/error) — no claim (fail-"
                        "closed, CLEAR).",
            target_url=url, response=body[:300],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "1-request"})]
        meta["introspection"] = False
        return rows, meta

    types = [t for t in schema.get("types", [])
             if isinstance(t, dict) and not t.get("name", "").startswith("__")]
    fields_total = sum(len(t.get("fields") or []) for t in types)
    rows = [make_finding(
        tool="graphql-schema-map",
        title=f"GraphQL introspection open at {url} "
              f"({len(types)} types, {fields_total} fields)",
        severity="low",
        description="The GraphQL endpoint accepts introspection queries — the "
                    "entire API map (types, fields, mutations) is publicly "
                    "readable. This is surface inventory (L0) + a lead (L1): "
                    "not a vulnerability, but it speeds up enumeration for "
                    "(CWE-200).",
        recommendation="Disable introspection in production when it is not "
                       "needed (many clients stay fine with build-time "
                       "schema).",
        cwe="CWE-200", target_url=url,
        request=f"POST {url} (introspection query) -> {status}",
        response=body[:400],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=1,
        extra={"category": "SURFACE", "safety_class": "1-request",
               "types": len(types), "fields": fields_total,
               "has_mutation": schema.get("mutationType") is not None})]
    meta["introspection"] = True
    meta["types"] = len(types)
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="graphql_schema_findings.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows, {**meta, "safety_class": "1-request"})
    print(f"graphql-schema-map: {len(rows)} findings ({meta.get('requests', 0)} POST) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
