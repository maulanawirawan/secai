r"""[SAFETY: read-only] graphql_depth_audit — audits the depth & cycles of a GraphQL
schema from an AVAILABLE INTROSPECTION result (JSON). ZERO network, read-only,
pure stdlib.

SCOPE: OFFLINE analysis of a stored schema. Executing real nested queries
against a server = a live attack outside this tool's form (an authorised
target, a separate testing tool). Live introspection = graphql_schema_map
(skills/, 1-request); /graphql surface detection = graphql_surface_
detector (skills/, 0-request).

Mechanism:
  1. Parse the introspection JSON: the {"data":{"__schema":...}} shape OR
     {"__schema":...} directly. It MUST carry type refs (fields[].type
     kind/ofType) — a schema without types = fail-closed (exit 2), not
     "analysed as best we can".
  2. Type graph: edge = an object-type field pointing to another object.
     DFS from the query root: cycles (User->posts->Post->author->User)
     = a structured depth-attack surface (queries can nest without
     limit UNLESS the server enforces a depth/complexity limit — that is
     not visible from the schema, so the FINDING = a structural fact + a limit
     recommendation, NOT a DoS claim).
  3. The maximum ACYCLIC depth from the root (the lower bound of legitimate
     depth); with cycles, the actual depth is UNBOUNDED.
  4. Alias amplification: LIST-typed root fields (query/mutation) =
     alias candidates a1:..a10: within ONE request.
  5. The mutation/subscription surface is counted (facts).

Verdict: a cycle = a structural fact proven from the schema -> status confirmed,
evidence_kind "arithmetic", verdict L3, poc = the full path chain.
Severity medium (needs confirmation of the server limit before becoming a DoS
finding — NO-FP). The rest info.

Fail-closed: missing file / broken JSON / no __schema / no
queryType / incomplete types -> exit 2.

Usage:
  python tools/graphql_depth_audit.py --schema schema.json --out f.json
Exit: 0 no cycles, 1 cycles/findings present, 2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "secai.graphql-depth-audit/1"
MAX_DEPTH_REPORT = 64  # path length limit in the poc (can be hundreds)


class SchemaError(ValueError):
    pass


def _unwrap_type(ref: dict) -> str | None:
    """Return the object name behind NON_NULL/LIST; None when it is not one."""
    kind = ref.get("kind")
    if kind in ("NON_NULL", "LIST"):
        nxt = ref.get("ofType")
        if nxt is None:
            raise SchemaError(
                f"ref {kind} without ofType — incomplete introspection")
        return _unwrap_type(nxt)
    if kind == "OBJECT":
        return ref.get("name")
    return None


def parse_schema(doc: dict) -> tuple[dict, dict[str, list[str]], dict]:
    """Parse JSON -> (schema, {type: [field]}, meta). Fail-closed."""
    if not isinstance(doc, dict):
        raise SchemaError("not a JSON object")
    schema = None
    if isinstance(doc.get("__schema"), dict):
        schema = doc["__schema"]
    elif isinstance(doc.get("data"), dict) and \
            isinstance(doc["data"].get("__schema"), dict):
        schema = doc["data"]["__schema"]
    if schema is None:
        raise SchemaError("no __schema — not an introspection result")

    types = schema.get("types")
    if not isinstance(types, list) or not types:
        raise SchemaError("__schema.types is empty — incomplete "
                          "introspection (full query: types{kind name fields{"
                          "name type{kind name ofType{...}}}})")

    fields_by_type: dict[str, list[str]] = {}
    type_kind: dict[str, str] = {}
    for t in types:
        name = t.get("name")
        kind = t.get("kind")
        if not name or not kind:
            raise SchemaError("type without name/kind")
        if name.startswith("__"):
            continue  # introspection type
        type_kind[name] = kind
        fields = []
        for f in t.get("fields") or []:
            fname = f.get("name")
            fref = f.get("type")
            if not fname or not isinstance(fref, dict):
                raise SchemaError(
                    f"field without name/type on type {name} — needs "
                    "full introspection with type refs")
            target = _unwrap_type(fref)
            if target and target in type_kind:
                fields.append(target)
            elif target and target not in fields_by_type and \
                    not target.startswith("__"):
                # object not registered yet (ordering) — record it for now
                fields.append(target)
        fields_by_type[name] = fields

    # validate that every target object is known (fail-closed for truncated schemas)
    for tname, fl in fields_by_type.items():
        for target in fl:
            if target not in type_kind:
                raise SchemaError(
                    f"type {target} (from {tname}) is not in __schema"
                    ".types — truncated introspection")

    q = schema.get("queryType") or {}
    qname = q.get("name")
    if not qname:
        raise SchemaError("no queryType.name")
    meta = {
        "query_type": qname,
        "mutation_type": (schema.get("mutationType") or {}).get("name"),
        "subscription_type": (schema.get("subscriptionType") or {}).get(
            "name"),
    }
    return schema, fields_by_type, meta


def find_cycles_from_root(fields_by_type: dict[str, list[str]],
                          root: str) -> tuple[list[list[str]], int]:
    """DFS from the root: collect cycles + the maximum acyclic depth."""
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()
    max_depth = 0

    def dfs(node: str, path: list[str], on_path: set[str]) -> None:
        nonlocal max_depth
        max_depth = max(max_depth, len(path))
        for target in fields_by_type.get(node, []):
            if target in on_path:
                i = path.index(target)
                cyc = tuple(path[i:])
                key = frozenset(cyc)
                if key not in seen_cycles:
                    seen_cycles.add(key)
                    cycles.append(path[i:] + [target])
                continue
            dfs(target, path + [target], on_path | {target})

    dfs(root, [root], {root})
    return cycles, max_depth


def list_root_fields(schema: dict, root_name: str | None,
                     fields_by_type: dict[str, list[str]]) -> list[str]:
    """Root fields wrapping a LIST at the outermost layer (alias
    amplification)."""
    if not root_name:
        return []
    t = next((x for x in schema.get("types", [])
              if x.get("name") == root_name), None)
    if not t:
        return []
    out: list[str] = []
    for f in t.get("fields") or []:
        ref = f.get("type") or {}
        cur = ref
        while cur.get("kind") == "NON_NULL":
            cur = cur.get("ofType") or {}
        if cur.get("kind") == "LIST":
            out.append(f.get("name", ""))
    return [n for n in out if n]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="[SAFETY: read-only] graphql_depth_audit — audit "
                    "schema depth/cycles from stored introspection "
                    "(ZERO network)")
    ap.add_argument("--schema", required=True,
                    help="JSON introspection (data.__schema / __schema)")
    ap.add_argument("--out", default="graphql_depth_audit_findings.json")
    args = ap.parse_args(argv)

    p = Path(args.schema)
    if not p.is_file():
        print(f"[graphql_depth_audit] schema not found: {p} (fail-closed)",
              file=sys.stderr)
        return 2
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        schema, fields_by_type, meta = parse_schema(doc)
    except (json.JSONDecodeError, SchemaError) as exc:
        print(f"[graphql_depth_audit] {exc} (fail-closed)", file=sys.stderr)
        return 2

    root = meta["query_type"]
    cycles, max_depth = find_cycles_from_root(fields_by_type, root)
    q_lists = list_root_fields(schema, root, fields_by_type)
    m_lists = list_root_fields(schema, meta["mutation_type"], fields_by_type)

    findings: list[dict] = []
    for cyc in cycles:
        chain = " -> ".join(cyc)
        poc = chain if len(chain) <= 300 else chain[:300] + " ..."
        findings.append(make_finding(
            tool="graphql-depth-audit",
            title=f"GraphQL type cycle: {cyc[0]} <-> {cyc[-2]}"
                  if len(cyc) > 1 else f"type cycle: {cyc[0]}",
            severity="medium",
            description=(
                f"The schema contains the cycle {chain} from root {root}. "
                "Nested queries can be built WITHOUT LIMIT in one "
                "request unless the server enforces a query depth/complexity "
                "limit — that limit is NOT visible from introspection, "
                "so this finding is a structural fact + a need to confirm the "
                "limit, not a DoS claim"),
            recommendation=(
                "Make sure the server enforces a depth limit (e.g. <=10), "
                "complexity/depth analysis, or mandatory pagination on "
                "list fields in the cycle; test the limit with ONE controlled "
                "nested query on an authorised target"),
            poc=poc,
            evidence_kind="arithmetic",
            finding_class="weakness",
            confidence=1.0,
            status="confirmed",
            verdict=2,
            extra={"cycle": cyc, "root": root, "schema": SCHEMA},
        ))
    if max_depth >= 2:
        findings.append(make_finding(
            tool="graphql-depth-audit",
            title=f"maximum acyclic depth {max_depth} from {root}",
            severity="info",
            description=(
                f"Longest object chain without repetition = {max_depth} "
                "levels — the lower bound of legitimate depth; with cycles, the actual "
                "depth is unbounded"
                if cycles else
                f"Longest object chain = {max_depth} levels from root "
                f"{root} — the schema has no cycles from the root"),
            recommendation="Compare with the server's depth limit; a limit "
                           "below the legitimate depth clients need = "
                           "broken functionality",
            evidence_kind="arithmetic",
            finding_class="observation",
            confidence=1.0,
            status="confirmed",
            verdict=2,
            extra={"max_acyclic_depth": max_depth, "root": root,
                   "schema": SCHEMA},
        ))
    if q_lists or m_lists:
        findings.append(make_finding(
            tool="graphql-depth-audit",
            title=f"alias amplification: {len(q_lists)} query fields + "
                  f"{len(m_lists)} mutation fields of LIST type",
            severity="info",
            description=(
                f"LIST-typed root fields: query={q_lists} "
                f"mutation={m_lists} — one request can multiply "
                "the same field via aliases (a1:..a10:) unless the server "
                "limits the alias count/complexity"),
            recommendation="Consider an alias/complexity budget per "
                           "request; WORTH confirming with the server, not "
                           "a conclusion",
            evidence_kind="arithmetic",
            finding_class="observation",
            confidence=1.0,
            status="confirmed",
            verdict=2,
            extra={"query_list_fields": q_lists,
                   "mutation_list_fields": m_lists, "schema": SCHEMA},
        ))

    meta.update({
        "schema": SCHEMA,
        "types": len(fields_by_type),
        "cycles": len(cycles),
        "max_acyclic_depth": max_depth,
        "query_list_fields": q_lists,
        "mutation_list_fields": m_lists,
        "note": "static schema analysis — server limits are not visible from "
                "introspection; DoS must be confirmed separately on an authorised "
                "target",
    })
    write_findings(args.out, findings, meta)
    # the exit code follows CYCLES (a structural weakness signal);
    # info observations (depth/LIST) are still written without changing the exit
    if cycles:
        print(f"[graphql_depth_audit] {len(cycles)} cycles, depth "
              f"{max_depth}, {len(q_lists) + len(m_lists)} field LIST "
              f"-> {args.out}")
        return 1
    print(f"[graphql_depth_audit] {meta['types']} types, no cycles from "
          f"root {root} (depth {max_depth}) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
