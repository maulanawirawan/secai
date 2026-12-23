"""graphql_active_check — small GraphQL servers, open and hardened."""
from __future__ import annotations

import json
import re

from active_helpers import run_skill, serve

import graphql_active_check as m


def _server(batch=True, alias=True, get=True, form=True, suggest=True, introspect="open"):
    def one(q):
        if "__schema" in q:
            if introspect == "closed" or (introspect == "regex" and "__schema{" in q):
                return {"errors": [{"message": "GraphQL introspection is not allowed"}]}
            return {"data": {"__schema": {"queryType": {"name": "Query"}}}}
        n = len(re.findall(r"a\d+:__typename", q))
        if n:
            return {"data": {f"a{i}": "Query" for i in range(n)}} if alias else \
                {"errors": [{"message": "query is too complex"}]}
        if q.replace(" ", "") == "{__typename}":
            return {"data": {"__typename": "Query"}}
        w = re.sub(r"[^a-z]", "", q)
        if suggest and w == "usr":
            return {"errors": [{"message": 'Cannot query field "usr" on type "Query". Did you mean "user" or "users"?'}]}
        return {"errors": [{"message": "Cannot query field"}]}

    def app(r):
        if r.path != "/graphql":
            return 404, [], "nope"
        ct = r.headers.get("content-type", "")
        if r.method == "GET":
            return (200, [], json.dumps(one(r.args.get("query", "")))) if get else (405, [], "")
        if "urlencoded" in ct:
            return (200, [], json.dumps(one(r.form.get("query", "")))) if form else (415, [], "")
        doc = json.loads(r.body)
        if isinstance(doc, list):
            return (200, [], json.dumps([one(d["query"]) for d in doc])) if batch else \
                (400, [], json.dumps({"errors": [{"message": "batching disabled"}]}))
        return 200, [("Content-Type", "application/json")], json.dumps(one(doc["query"]))
    return app


def _run(tmp_path, app, path="/graphql"):
    with serve(app) as (base, log):
        code, rows, meta, _ = run_skill(m, ["--url", base + path], tmp_path / "o.json", lab=False)
    return code, {r["check"] if "check" in r else r.get("extra", {}).get("check"): r for r in rows}, meta, log


def test_open_server_reports_every_weakness(tmp_path):
    code, rows, meta, log = _run(tmp_path, _server())
    assert code == 0 and len(log) <= m.BUDGET
    assert {"batching", "aliases", "get-queries", "form-post", "suggestions"} <= set(rows)
    assert meta["recovered_fields"] == ["user", "users"]
    assert all(r["verdict"] <= 2 for r in rows.values())


def test_hardened_server_is_clean(tmp_path):
    _, rows, meta, _ = _run(tmp_path, _server(False, False, False, False, False, "closed"))
    assert list(rows) == ["clear"] and meta["graphql"] is True


def test_introspection_block_by_regex_is_bypassed(tmp_path):
    _, rows, _, _ = _run(tmp_path, _server(False, False, False, False, False, "regex"))
    assert "introspection-filter-bypass" in rows


def test_not_graphql_stops_after_one_request(tmp_path):
    _, rows, meta, log = _run(tmp_path, _server(), path="/other")
    assert meta["graphql"] is False and len(log) == 1 and list(rows) == ["clear"]
