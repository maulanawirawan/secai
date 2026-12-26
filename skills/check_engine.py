"""[SAFETY: bounded-requests] check-engine — runs secai's own declarative
checks (assets/checks/*.json) against ONE authorised host. No external
template engine and no external corpus.

What makes a check file here different: it must carry its own evidence.
Every check ships sample responses that must match and lookalikes that must
not. The engine runs those samples first and refuses to send a single
request when any of them fails, when a key is unknown, or when a pattern
does not compile. A typo can therefore never turn into "nothing found".

A live match counts only when
  1. the check matches the real response,
  2. it matches again on a second request, and
  3. the same check does NOT match a random path in the same directory
     (a server that answers everything alike is discarded).
Matched, repeated and controlled = L3 with request and response. Matched
once = L1. An unreachable host is reported as unknown.

Check format (JSON, one per file, file name = id):
  id, name, severity, cwe?, description, recommendation, references?
  request: {path, method? GET|HEAD, headers?}
  match:   {status: [200]} | {header: {name, regex}} | {body_contains: "x"}
           | {body_regex: "x"} | {json: {path: "a.b", equals|type|regex}}
           | {all: [...]} | {any: [...]} | {not: {...}}
  extract: {name: regex with one group}      (optional, shown in the result)
  tests:   {match: [response, ...], no_match: [response, ...]}
           response = {status, headers?, body?}

Usage:
  python skills/check_engine.py --self-test
  python skills/check_engine.py --url https://host --out o.json
  python skills/check_engine.py --url https://host --only git-config-exposed
Exit: 0 done; 2 invalid check, unusable URL or input error.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import SEVERITIES, make_finding, write_findings  # noqa: E402
from http_probe import BudgetExceeded, Probe  # noqa: E402
from ua import user_agent  # noqa: E402

TOOL = "check-engine"
SCHEMA = "secai.check-engine/1"
CHECKS = ROOT / "assets" / "checks"
KEYS = {"id", "name", "severity", "cwe", "description", "recommendation", "references", "request", "match", "extract", "tests"}
NEEDED = {"id", "name", "severity", "description", "recommendation", "request", "match", "tests"}
JSON_TYPES = {"string": str, "array": list, "object": dict, "number": (int, float), "boolean": bool}


class CheckError(ValueError):
    """A check file is invalid."""


def _json_at(body: str, path: str):
    node = json.loads(body)
    for part in path.split(".") if path else []:
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def matches(m: dict, r: dict) -> bool:
    """Evaluates one validated matcher against {status, headers, body}."""
    (kind, arg), = m.items()
    body, headers = r.get("body") or "", {k.lower(): v for k, v in (r.get("headers") or {}).items()}
    if kind == "all":
        return all(matches(x, r) for x in arg)
    if kind == "any":
        return any(matches(x, r) for x in arg)
    if kind == "not":
        return not matches(arg, r)
    if kind == "status":
        return r.get("status") in arg
    if kind == "header":
        v = headers.get(arg["name"].lower())
        return v is not None and re.search(arg["regex"], v, re.I) is not None
    if kind == "body_contains":
        return all(x in body for x in ([arg] if isinstance(arg, str) else arg))
    if kind == "body_regex":
        return re.search(arg, body, re.M) is not None
    try:
        v = _json_at(body, arg["path"])
    except (ValueError, KeyError, IndexError, TypeError):
        return False
    if "equals" in arg:
        return v == arg["equals"]
    if "type" in arg:
        return isinstance(v, JSON_TYPES[arg["type"]]) and not (arg["type"] == "number" and isinstance(v, bool))
    return isinstance(v, (str, int, float)) and re.search(arg["regex"], str(v)) is not None


def _check_matcher(m) -> None:
    if not isinstance(m, dict) or len(m) != 1:
        raise CheckError(f"a matcher needs exactly one key: {m!r}")
    (kind, arg), = m.items()
    if kind in ("all", "any"):
        if not isinstance(arg, list) or not arg:
            raise CheckError(f"{kind} needs a non-empty list")
        for x in arg:
            _check_matcher(x)
    elif kind == "not":
        _check_matcher(arg)
    elif kind == "status":
        if not isinstance(arg, list) or not all(isinstance(x, int) for x in arg):
            raise CheckError("status needs a list of numbers")
    elif kind == "header":
        if not isinstance(arg, dict) or set(arg) != {"name", "regex"}:
            raise CheckError("header needs name and regex")
        re.compile(arg["regex"])
    elif kind == "body_contains":
        if not arg or not (isinstance(arg, str) or isinstance(arg, list) and all(isinstance(x, str) and x for x in arg)):
            raise CheckError("body_contains needs text")
    elif kind == "body_regex":
        re.compile(arg)
    elif kind == "json":
        if not isinstance(arg, dict) or "path" not in arg or len(set(arg) & {"equals", "type", "regex"}) != 1 or \
                set(arg) - {"path", "equals", "type", "regex"} or arg.get("type", "string") not in JSON_TYPES:
            raise CheckError("json needs path and one of equals, type, regex")
        re.compile(arg.get("regex", ""))
    else:
        raise CheckError(f"unknown matcher {kind!r}")


def validate(c: dict) -> None:
    """Raises CheckError unless the check is complete and its samples hold."""
    if set(c) - KEYS - {"_file"}:
        raise CheckError(f"unknown key: {', '.join(sorted(set(c) - KEYS - {'_file'}))}")
    if NEEDED - set(c):
        raise CheckError(f"missing key: {', '.join(sorted(NEEDED - set(c)))}")
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", str(c["id"])):
        raise CheckError("id must be lower-case words joined by hyphens")
    if c["severity"] not in SEVERITIES:
        raise CheckError(f"invalid severity {c['severity']!r}")
    req = c["request"]
    if not isinstance(req, dict) or set(req) - {"path", "method", "headers"} or not str(req.get("path", "")).startswith("/") \
            or str(req["path"]).startswith("//"):
        raise CheckError("request.path must be an absolute path on the target")
    if req.get("method", "GET") not in ("GET", "HEAD"):
        raise CheckError("only GET and HEAD are allowed")
    try:
        _check_matcher(c["match"])
        for x in (c.get("extract") or {}).values():
            if re.compile(x).groups != 1:
                raise CheckError("an extract pattern needs exactly one group")
    except re.error as exc:
        raise CheckError(f"pattern does not compile: {exc}") from exc
    t = c["tests"]
    if not isinstance(t, dict) or not t.get("match") or not t.get("no_match"):
        raise CheckError("tests need at least one match and one no_match sample")
    for want in ("match", "no_match"):
        for i, r in enumerate(t[want]):
            if matches(c["match"], r) != (want == "match"):
                raise CheckError(f"self-test failed: tests.{want}[{i}]")


def load_checks(path: "Path | str") -> list[dict]:
    p = Path(path)
    files = sorted(p.glob("*.json")) if p.is_dir() else [p] if p.is_file() else []
    if not files:
        raise CheckError(f"no check files in {p}")
    out, seen = [], {}
    for f in files:
        try:
            c = json.loads(f.read_text(encoding="utf-8"))
            if not isinstance(c, dict):
                raise CheckError("not a JSON object")
            validate(c)
        except (json.JSONDecodeError, CheckError) as exc:
            cid = c.get("id", "?") if isinstance(locals().get("c"), dict) else "?"
            raise CheckError(f"{f.name} ({cid}): {exc}") from exc
        if c["id"] in seen:
            raise CheckError(f"{f.name}: id {c['id']} is already used by {seen[c['id']]}")
        seen[c["id"]] = f.name
        out.append({**c, "_file": str(f)})
    return out


def control_path(path: str) -> str:
    """A random sibling of the path, with the same extension."""
    base, _, query = path.partition("?")
    head, _, name = base.rstrip("/").rpartition("/")
    ext = "." + name.rsplit(".", 1)[1] if "." in name[1:] else ""
    return f"{head}/secai{secrets.token_hex(6)}{ext}" + (f"?{query}" if query else "")


def audit(url: str, checks: list[dict], obs: dict) -> tuple[list[dict], dict]:
    """Pure: {id: {first, second, control}} plus "_reachable" -> (rows, meta)."""
    meta = {"url": url, "schema": SCHEMA, "checks": len(checks), "reachable": obs["_reachable"],
            "not_run": [c["id"] for c in checks if c["id"] not in obs], "discarded_by_control": [], "matched": []}
    rows = []
    for c in checks:
        o = obs.get(c["id"])
        if not o or not matches(c["match"], o["first"]):
            continue
        if o["control"] and matches(c["match"], o["control"]):
            meta["discarded_by_control"].append(c["id"])
            continue
        proof = bool(o["second"]) and matches(c["match"], o["second"]) and bool(o["control"]) and \
            o["control"]["status"] is not None
        meta["matched"].append(c["id"])
        info = "; ".join(f"{k}: {m.group(1)[:200]}" for k, x in (c.get("extract") or {}).items()
                         if (m := re.search(x, o["first"]["body"], re.M)))
        rows.append(make_finding(
            tool=TOOL, title=f"{c['name']} on {url}", severity=c["severity"], cwe=c.get("cwe"),
            description=c["description"] + (f" Found: {info}." if info else "") +
            (" Seen twice; a random path in the same directory does not match." if proof else
             " Seen once only; it did not repeat, so this is a lead."),
            recommendation=c["recommendation"], target_url=o["first"]["url"], request=o["first"]["request"],
            response=f"HTTP {o['first']['status']}\n{o['first']['body'][:500]}", evidence_kind="request-response",
            status="confirmed", verdict=3 if proof else 1, confidence=1.0 if proof else 0.4,
            extra={"category": "EXPOSURE", "safety_class": "bounded-requests", "check": c["id"],
                   "references": c.get("references", [])}))
    if not rows:
        why = (f"{len(checks) - len(meta['not_run'])} checks ran, none matched." if obs["_reachable"] else
               "The host did not answer. This is unknown, not clean.")
        rows.append(make_finding(
            tool=TOOL, title=f"No check matched on {url}", severity="info", description=why, target_url=url,
            evidence_kind="request-response", finding_class="posture", verdict=0, confidence=1.0,
            status="confirmed" if obs["_reachable"] else "unconfirmed",
            extra={"category": "CLEAR" if obs["_reachable"] else "MISC", "safety_class": "bounded-requests",
                   "check": "clear" if obs["_reachable"] else "no-answer"}))
    return rows, meta


def observe(base: str, checks: list[dict], probe: Probe) -> dict:
    obs: dict = {"_reachable": False}
    cache: dict = {}
    try:
        for c in checks:
            q = c["request"]
            key = (q.get("method", "GET"), q["path"], json.dumps(q.get("headers") or {}, sort_keys=True))
            r = cache.get(key) or probe.send(base + q["path"], key[0], q.get("headers"))
            cache[key] = r
            if r["status"] is None:
                if not obs["_reachable"] and len(cache) >= 2:
                    break  # two failures and no answer yet: the host is down
                continue
            obs["_reachable"] = True
            obs[c["id"]] = o = {"first": r, "second": None, "control": None}
            if matches(c["match"], r):
                o["control"] = probe.send(base + control_path(q["path"]), key[0], q.get("headers"))
                if not matches(c["match"], o["control"]):
                    o["second"] = probe.send(base + q["path"], key[0], q.get("headers"))
    except BudgetExceeded:
        pass
    return obs


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description="[SAFETY: bounded-requests] check-engine: secai's own declarative checks, "
                                             "each with its own proof and control.")
    ap.add_argument("--url", help="base URL of the authorised host")
    ap.add_argument("--checks", default=str(CHECKS), help="check file or directory (default: assets/checks)")
    ap.add_argument("--only", action="append", default=[], help="run only this check id (repeatable)")
    ap.add_argument("--self-test", action="store_true", help="validate the checks and their samples, send nothing")
    ap.add_argument("--max-requests", type=int, default=120)
    ap.add_argument("--out", default="check_engine.json")
    args = ap.parse_args(argv)

    def bad(msg) -> int:
        print(f"[{TOOL}] input error: {msg}", file=sys.stderr)
        return 2
    try:
        checks = load_checks(args.checks)
    except CheckError as exc:
        return bad(exc)
    if args.only:
        unknown = set(args.only) - {c["id"] for c in checks}
        if unknown:
            return bad(f"no such check: {', '.join(sorted(unknown))}")
        checks = [c for c in checks if c["id"] in args.only]
    if args.self_test:
        print(f"{TOOL}: {len(checks)} checks valid, every sample behaves as declared")
        return 0
    url = args.url or ""
    url = url if "://" in url else "https://" + url
    p = urllib.parse.urlsplit(url)
    if not args.url or p.scheme not in ("http", "https") or not p.hostname:
        return bad("--url must be an http(s) URL")
    base = f"{p.scheme}://{p.netloc}" + p.path.rstrip("/")
    probe = Probe(args.max_requests, user_agent=user_agent())
    rows, meta = audit(base, checks, observe(base, checks, probe))
    meta.update({"requests": probe.sent, "safety_class": "bounded-requests"})
    write_findings(args.out, rows, meta)
    print(f"{TOOL}: {meta['checks']} checks, {len(meta['matched'])} matched, "
          f"{len(meta['discarded_by_control'])} discarded by control ({probe.sent} requests) -> {args.out}")
    if meta["not_run"]:
        print(f"note: {len(meta['not_run'])} checks did not run (host down or budget used up)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
