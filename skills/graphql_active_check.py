"""[SAFETY: bounded-requests] graphql-active-check — how does ONE GraphQL
endpoint handle batching, aliases, GET, form posts, introspection filters
and typo hints? At most 16 harmless requests: every query is `__typename`,
one introspection line, or a misspelled field. No mutation is ever sent.

Niche vs existing code: graphql_surface_detector reads stored HTML,
graphql_schema_map sends one introspection query, graphql_depth_audit works
on a stored schema. None of them tests the request handling.

Checks (posture: L1, or L2 when a block was demonstrably bypassed):
  batching      a JSON array of 10 operations is answered in full; limits
                counted per request do not count operations
  aliases       50 aliases of one field are answered in one operation
  get-queries   queries run over GET (cacheable, no preflight)
  form-post     queries run as a form post, so another site can send them;
                matters when mutations are accepted the same way
  suggestions   error hints name real fields although the schema is meant
                to be hidden; recovered names are listed
  introspection-filter-bypass  the plain introspection query is refused but
                an equivalent spelling is answered

The first request decides whether this is GraphQL at all. If it is not,
the skill stops there. An unreachable host is unknown, never clean.

Exit: 0 report written; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from http_probe import Probe  # noqa: E402
from ua import user_agent  # noqa: E402

TOOL = "graphql-active-check"
SCHEMA = "secai.graphql-active-check/1"
BUDGET = 16
ALIASES, BATCH = 50, 10
PING = "{__typename}"
INTRO = "{__schema{queryType{name}}}"
INTRO_SPELLINGS = ("{__schema\n{queryType{name}}}", "{__schema,{queryType{name}}}",
                   "query a{b:__schema{queryType{name}}}",
                   "fragment f on Query{__schema {queryType{name}}} query{...f}")
TYPOS = ("usr", "acount", "ordr", "prodct")
HINT = re.compile(r"[\"'`]([A-Za-z_]\w*)[\"'`]")

FACTS = {
    "batching": ("low", "CWE-770", f"A JSON array with {BATCH} operations is answered in full.",
                 "Turn batching off, or count operations instead of requests in every limit."),
    "aliases": ("low", "CWE-770", f"{ALIASES} aliases of one field are answered in one operation.",
                "Add a cost or alias limit, and count login or code checks per call of the resolver."),
    "get-queries": ("info", None, "Queries are executed over GET.",
                    "Accept POST with application/json only, and never run mutations over GET."),
    "form-post": ("low", "CWE-352", "A query sent as an HTML form post is executed. When mutations are accepted "
                  "the same way and the session is a cookie, another site can send them.",
                  "Refuse every content type except application/json, or require a custom header."),
    "suggestions": ("low", "CWE-209", "Error messages suggest real field names, which rebuilds a hidden schema.",
                    "Turn field suggestions off in production."),
    "introspection-filter-bypass": ("medium", "CWE-693", "The plain introspection query is refused, but an "
                                    "equivalent spelling is answered.",
                                    "Disable introspection in the server itself, not with a text filter."),
}


def _doc(r: dict):
    try:
        return json.loads(r["body"])
    except (json.JSONDecodeError, TypeError):
        return None


def _data(r: dict) -> dict:
    d = _doc(r)
    return d["data"] if isinstance(d, dict) and isinstance(d.get("data"), dict) else {}


def _errors(r: dict) -> list[str]:
    d = _doc(r)
    errs = d.get("errors") if isinstance(d, dict) else None
    return [str(e.get("message", "")) for e in errs if isinstance(e, dict)] if isinstance(errs, list) else []


def audit(url: str, obs: dict) -> tuple[list[dict], dict]:
    """Pure: {reached, graphql, hits: {check: {request, response}}, fields} -> (rows, meta)."""
    meta = {"url": url, "schema": SCHEMA, "graphql": obs["graphql"], "recovered_fields": obs["fields"],
            "checks_hit": sorted(obs["hits"])}
    common = {"tool": TOOL, "target_url": url, "status": "confirmed", "finding_class": "posture",
              "evidence_kind": "request-response"}
    rows = []
    for check, ev in sorted(obs["hits"].items()):
        sev, cwe, text, fix = FACTS[check]
        if check == "suggestions":
            text += " Recovered: " + ", ".join(obs["fields"])
        rows.append(make_finding(
            **common, title=f"GraphQL {check} on {url}", severity=sev, cwe=cwe, description=text,
            recommendation=fix, request=ev["request"], response=ev["body"][:300],
            verdict=2 if check == "introspection-filter-bypass" else 1, confidence=0.9,
            extra={"category": "LEAD", "safety_class": "bounded-requests", "check": check}))
    if not rows:
        why = ("The host did not answer; this is unknown, not clean." if not obs["reached"] else
               "The endpoint does not answer as GraphQL." if not obs["graphql"] else
               "Batching, aliases, GET, form posts, hints and introspection spellings were all refused.")
        common["status"] = "confirmed" if obs["reached"] else "unconfirmed"
        rows.append(make_finding(
            **common, title=f"No GraphQL request-handling weakness seen on {url}", severity="info",
            description=why, verdict=0, confidence=1.0,
            extra={"category": "CLEAR" if obs["reached"] else "MISC", "safety_class": "bounded-requests",
                   "check": "clear" if obs["reached"] else "no-answer"}))
    return rows, meta


def observe(url: str, probe: Probe) -> dict:
    def post(q, ctype="application/json"):
        body = urllib.parse.urlencode({"query": q}).encode() if "form" in ctype else json.dumps(q).encode()
        return probe.send(url, "POST", {"Content-Type": ctype, "Accept": "application/json"}, body)

    def get(q):
        return probe.send(f"{url}{'&' if '?' in url else '?'}query={urllib.parse.quote(q)}",
                          headers={"Accept": "application/json"})
    first = post({"query": PING})
    obs = {"reached": first["status"] is not None, "hits": {}, "fields": [],
           "graphql": "__typename" in _data(first) or bool(_errors(first))}
    if not obs["graphql"]:
        return obs
    r = get(PING)
    get_ok = "__typename" in _data(r)
    if get_ok:
        obs["hits"]["get-queries"] = r
    r = post(PING, "application/x-www-form-urlencoded")
    if "__typename" in _data(r):
        obs["hits"]["form-post"] = r
    r = post([{"query": PING}] * BATCH)
    d = _doc(r)
    if isinstance(d, list) and len(d) == BATCH and all(isinstance(x, dict) and x.get("data") for x in d):
        obs["hits"]["batching"] = r
    r = post({"query": "{" + " ".join(f"a{i}:__typename" for i in range(ALIASES)) + "}"})
    if len(_data(r)) == ALIASES:
        obs["hits"]["aliases"] = r
    if "__schema" not in _data(post({"query": INTRO})):
        for q in INTRO_SPELLINGS:
            r = post({"query": q})
            if _data(r):
                obs["hits"]["introspection-filter-bypass"] = r
                break
        else:
            r = get(INTRO)
            if get_ok and _data(r):
                obs["hits"]["introspection-filter-bypass"] = r
    names: set[str] = set()
    for t in TYPOS:
        r = post({"query": "{" + t + "}"})
        for msg in _errors(r):
            if "did you mean" in msg.lower():
                found = set(HINT.findall(msg[msg.lower().index("did you mean"):])) - {t}
                if found:
                    names |= found
                    obs["hits"].setdefault("suggestions", r)
    obs["fields"] = sorted(names)
    return obs


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description="[SAFETY: bounded-requests] graphql-active-check: request handling "
                                             "of one GraphQL endpoint, at most 16 harmless requests.")
    ap.add_argument("--url", required=True, help="GraphQL endpoint, or a site root (then /graphql is used)")
    ap.add_argument("--out", default="graphql_active_check.json")
    args = ap.parse_args(argv)
    url = args.url if "://" in args.url else "https://" + args.url
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        print(f"[{TOOL}] input error: not an http(s) URL: {args.url}", file=sys.stderr)
        return 2
    if p.path in ("", "/"):
        url = urllib.parse.urlunsplit(p._replace(path="/graphql"))
    probe = Probe(BUDGET, user_agent=user_agent())
    rows, meta = audit(url, observe(url, probe))
    meta.update({"requests": probe.sent, "safety_class": "bounded-requests"})
    write_findings(args.out, rows, meta)
    print(f"{TOOL}: graphql={meta['graphql']} hits={meta['checks_hit']} ({probe.sent} requests) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
