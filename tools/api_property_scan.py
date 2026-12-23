"""[AUDIT: read-only] api_property_scan — static audit of API response
property exposure and mass-assignment candidates from captured request
bodies, ENTIRELY offline (captured JSON, zero network).

  property-exposure  classifies property names in response objects
                     against a sensitivity taxonomy (critical/high/
                     medium/low) — properties that leak out to the
                     client although they are not needed = excessive data
                     exposure (BOPLA). When an allowlist of expected fields
                     is given (--expected), only properties
                     OUTSIDE the allowlist are reported.
  mass-assignment    privileged field candidates in captured request bodies
                     (role/is_admin/account_balance/...) = LEAD; proof that
                     the server accepts them is only possible via a live playbook.

Name matching = camelCase tokenisation + non-alphanumeric separators:
"role" matches "userRole"/"user_role" but NOT "console"/
"enrolled" (anti-FP). Compound names ("credit_card", "api_key",
"password_hash") are checked as normalised phrases.

Input:
  --file resp.json        one JSON response object/array
  --file capture.jsonl    JSONL: {"path": "/api/x", "response": {...}}
  --expected-file f.json  {"path": ["id","name"]} = legitimate fields per path
  --expected "/api/x=id,name"   CLI form
  --request-file body.json     captured request body (mass-assignment
                               mass-assignment)
Fail-closed: empty file / zero parsed objects / invalid JSON ->
exit 2. Deterministic, sorted JSON output. Findings = LEADs for triage,
not confirmed vulnerability verdicts.

Usage:
  python tools/api_property_scan.py --file resp.json --out findings.json
  python tools/api_property_scan.py --file capture.jsonl --expected-file allow.json
  python tools/api_property_scan.py --file resp.json --request-file body.json
Exit: 0 done (findings still exit 0); 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.api-property-scan/1"
MAX_FILE_BYTES = 8 * 1024 * 1024

# remapped). Phrase = normalised name (lowercase, without
# separators); token = a single word from tokenisation.
SENSITIVE_FRASES: dict[str, tuple[str, ...]] = {
    "critical": ("passwordhash", "secretkey", "privatekey", "accesstoken",
                 "refreshtoken", "apikey", "clientsecret", "authheader"),
    "high": ("socialsecurity", "creditcard", "cardnumber", "bankaccount",
             "routingnumber", "cardcvv", "accountbalance",
             "balanceamount"),
    "medium": ("internalnotes", "adminnotes", "createdby", "modifiedby",
               "sessionid", "ipaddress", "permissionlist", "userrole",
               "rolename", "isadmin", "issuperuser", "privilegelevel",
               "accesslevel"),
    "low": ("dateofbirth", "phonenumber", "postaladdress", "streetaddress",
            "emailaddress"),
}
SENSITIVE_TOKENS: dict[str, tuple[str, ...]] = {
    "critical": ("password", "secret", "token", "credential", "apikey"),
    "high": ("ssn", "cvv", "cvc", "iban", "salary", "income"),
    "medium": ("role", "permission", "privilege", "admin", "session"),
    "low": ("phone", "address", "gender", "ethnicity", "age", "dob"),
}
# Note: a bcrypt/hash-formatted "password" in a response = critical
# (passwordhash); a field named just "hash" is NOT considered sensitive.

# Privileged fields that must NOT be accepted from the client (mass-assignment
# candidates; source-list concept, verified via a live playbook).
MASS_ASSIGN_TOKENS: frozenset[str] = frozenset({
    "role", "admin", "isadmin", "issuperuser", "isstaff", "isverified",
    "isactive", "emailverified", "verified", "accounttype", "tier",
    "subscription", "permissions", "privilege", "creditlimit",
    "discountrate", "accountbalance", "balance", "ratelimit", "quota",
})
MASS_ASSIGN_FRASES: frozenset[str] = frozenset({
    "isadmin", "issuperuser", "isverified", "isactive", "emailverified",
    "accounttype", "subscriptiontier", "discountrate", "creditlimit",
    "accountbalance", "ratelimit", "userrole", "rolename",
    "permissionlist", "privilegelevel",
})

_TOKEN_RE = re.compile(r"[a-z]+|\d+")
_SEV_RANK = ("critical", "high", "medium", "low")

# Phrases containing sensitive words that are usually NOT sensitive
# (anti-FP): pagination/cursor tokens, etc.
_BENIGN_FRASES: frozenset[str] = frozenset({
    "nexttoken", "pagetoken", "paginationtoken", "cursortoken",
    "nextpagetoken", "tokencount", "tokenbucket", "ratelimit",
})


def _norm_name(name: str) -> str:
    """camelCase + separators -> lowercase phrase without separators."""
    # insert a space before uppercase letters, then lower
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return re.sub(r"[^a-z0-9]+", "", spaced.lower())


def _tokens(name: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return _TOKEN_RE.findall(spaced.lower())


def classify_property(name: str) -> str | None:
    """Return the severity for a property name, or None when ordinary."""
    norm = _norm_name(name)
    if norm in _BENIGN_FRASES:
        return None
    toks = set(_tokens(name))
    for sev in _SEV_RANK:
        if any(p in norm for p in SENSITIVE_FRASES.get(sev, ())):
            return sev
        if any(tok in SENSITIVE_TOKENS.get(sev, ()) for tok in toks):
            return sev
    return None


def is_privileged(name: str) -> bool:
    """True when the property name is a mass-assignment candidate."""
    norm = _norm_name(name)
    if norm in MASS_ASSIGN_FRASES:
        return True
    return any(tok in MASS_ASSIGN_TOKENS for tok in _tokens(name))


# ------------------------------------------------------------- walk
def walk_objects(node: object, prefix: str = "",
                 out: list[tuple[str, str, str]] | None = None,
                 depth: int = 0) -> list[tuple[str, str, str]]:
    """Collect (key_path, leaf_property_name, value_repr) from an object.

    Lists are walked (indexes simplified to '[]') to catch fields
    inside response arrays. Depth is limited to prevent runaway structures.
    """
    if out is None:
        out = []
    if depth > 12:
        return out
    if isinstance(node, dict):
        for key, val in node.items():
            kpath = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(val, (dict, list)):
                out.append((kpath, key, ""))
                walk_objects(val, kpath, out, depth + 1)
            else:
                out.append((kpath, key, str(val)[:60]))
    elif isinstance(node, list):
        for item in node[:50]:
            walk_objects(item, prefix, out, depth + 1)
    return out


# ------------------------------------------------------------- parse
def _load_objects(text: str, src: str) -> list[tuple[str, dict]]:
    """Parse JSON/JSONL text -> [(path, response_obj)].

    Recognised envelope: an object with a path/endpoint key + response.
    """
    stripped = text.strip()
    objs: list[object] = []
    if stripped.startswith("{") and "\n" in stripped:
        # try JSONL first: each line is one JSON object
        try:
            objs = [json.loads(ln) for ln in stripped.splitlines()
                    if ln.strip()]
        except json.JSONDecodeError:
            objs = []
    if not objs:
        try:
            objs = [json.loads(stripped)]
        except json.JSONDecodeError as exc:
            raise ValueError(f"{src}: invalid JSON ({exc})") from None

    out: list[tuple[str, dict]] = []
    for i, ob in enumerate(objs):
        if isinstance(ob, dict) and "response" in ob:
            path = str(ob.get("path") or ob.get("endpoint") or "")
            resp = ob["response"]
        else:
            path, resp = "", ob
        if not isinstance(resp, (dict, list)):
            raise ValueError(
                f"{src}#{i + 1}: response is not a JSON object/array")
        out.append((path, resp))
    return out


def _load_expected(path_pairs: list[str], exp_file: str | None) \
        -> dict[str, set[str]]:
    exp: dict[str, set[str]] = {}
    if exp_file:
        p = Path(exp_file)
        if not p.is_file():
            raise ValueError(f"expected-file not found: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("expected-file must be an object {path: [field]}")
        for k, v in data.items():
            exp[k] = {str(x) for x in v}
    for pair in path_pairs:
        if "=" not in pair:
            raise ValueError(f"--expected needs the form path=f1,f2: {pair}")
        k, fields = pair.split("=", 1)
        exp[k] = {f.strip() for f in fields.split(",") if f.strip()}
    return exp


# ------------------------------------------------------------- scan
def scan(paths: list[tuple[str, object]],
         expected: dict[str, set[str]],
         request_obj: object | None) -> dict:
    findings: list[dict] = []
    for path, resp in paths:
        allowed = set(expected.get(path, set()))
        for kpath, name, _val in walk_objects(resp):
            leaf = kpath.rsplit(".", 1)[-1]
            sev = classify_property(name)
            if sev is None:
                continue
            if allowed and leaf in allowed:
                continue  # a legitimate field according to the allowlist
            findings.append({
                "type": "property-exposure", "severity": sev,
                "path": path, "property": kpath,
                "in_allowlist": bool(allowed),
            })
        if allowed:
            # sensitive properties outside the allowlist are already captured;
            # record allowlist names that were not found (config errors)
            present = {kp.rsplit(".", 1)[-1] for kp, _n, _v
                       in walk_objects(resp)}
            for miss in sorted(allowed - present):
                findings.append({
                    "type": "allowlist-mismatch", "severity": "info",
                    "path": path, "property": miss,
                    "in_allowlist": True,
                })
    if request_obj is not None:
        for kpath, name, _val in walk_objects(request_obj):
            if is_privileged(name):
                findings.append({
                    "type": "mass-assignment-candidate",
                    "severity": "high", "path": "(request)",
                    "property": kpath, "in_allowlist": False,
                })
    findings.sort(key=lambda f: (f["type"], f["path"], f["property"]))
    stats: dict[str, int] = {}
    for f in findings:
        stats[f["severity"]] = stats.get(f["severity"], 0) + 1
    return {"schema": SCHEMA, "stats": stats, "findings": findings}


# ------------------------------------------------------------- cli
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Static audit of API response property exposure "
                    "(BOPLA) — offline, fail-closed.")
    ap.add_argument("--file", action="append", default=[],
                    help="captured response file (JSON/JSONL), repeatable")
    ap.add_argument("--expected", action="append", default=[],
                    metavar="PATH=f1,f2",
                    help="allowlist of legitimate fields per path")
    ap.add_argument("--expected-file", help="JSON file {path: [field]}")
    ap.add_argument("--request-file", help="captured request body")
    ap.add_argument("--out", help="write JSON to a file (in addition to stdout)")
    args = ap.parse_args(argv)

    try:
        if not args.file:
            raise ValueError("--file is required (captured JSON/JSONL)")
        paths: list[tuple[str, dict]] = []
        for fp in args.file:
            p = Path(fp)
            if not p.is_file():
                raise ValueError(f"file not found: {p}")
            if p.stat().st_size > MAX_FILE_BYTES:
                raise ValueError(f"file exceeds "
                                 f"{MAX_FILE_BYTES} byte: {p}")
            text = p.read_text(encoding="utf-8", errors="replace")
            paths.extend(_load_objects(text, p.name))
        if not paths:
            raise ValueError("zero response objects parsed")
        expected = _load_expected(args.expected, args.expected_file)
        request_obj = None
        if args.request_file:
            rp = Path(args.request_file)
            if not rp.is_file():
                raise ValueError(f"request-file not found: {rp}")
            request_obj = json.loads(
                rp.read_text(encoding="utf-8", errors="replace"))
    except ValueError as exc:
        print(f"[api-property-scan] input error: {exc}", file=sys.stderr)
        return 2

    result = scan(paths, expected, request_obj)
    rendered = json.dumps(result, ensure_ascii=False, indent=2,
                          sort_keys=True)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
