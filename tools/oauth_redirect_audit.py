"""[AUDIT: read-only] oauth_redirect_audit — OFFLINE audit of OAuth 2.0
redirect_uri validation & flow posture from CAPTURED probe EVIDENCE (zero
network — the evidence is produced by the operator in an authorised lab, this tool only
classifies it).

Input -> mechanism -> output:
  - INPUT  --matrix + --canonical : print the probe matrix (a plan,
    no network). INPUT --evidence : operator capture JSON:
    {"target": "...", "probes": [{"id", "status", "location",
    "redirect_uri"?, "response_type"?, "send_state"?, "pkce"?}, ...],
    "exchanges": [{"id": "code-replay", "attempts": [200, 200]}]}
  - MECHANISM: CONTROL gate first — the `baseline` probe (canonical
    redirect_uri) must be proven to issue a code to the canonical origin; without
    the control, the differential is invalid (exit 2, fail-closed). Then each
    probe is directed: decision = issued (3xx + location carrying code/
    access_token) vs rejected (4xx/error=) vs other; origin FINAL
    location origin is compared with the canonical origin.
  - OUTPUT core contract findings.json (make_finding/write_findings) +
    summary. code/token values in evidence are ALWAYS redacted (deterministic
    hash marker in the style of tools/redact.py) — values are never written
    out.

Decision -> finding mapping (anti-FP):
  - cross-origin variants (host/port/scheme differing from canonical —
    including http downgrade) accepted + code issued -> high CWE-601
    confirmed L3 (redacted request/response evidence);
  - implicit flow (response_type=token) accepted, access_token in the
    fragment -> medium CWE-319 confirmed L3 (leaks via history/
    Referer/log);
  - the same code exchanged successfully >= 2x -> high CWE-294 confirmed L3
    (single use not enforced);
  - SAME-origin variants (trailing-slash/case/path-append) accepted ->
    low L1 unconfirmed (prefix-matching indication — normalisation can be
    legitimate, not claimed);
  - code issued without state -> info L1 unconfirmed (state is the
    CLIENT's duty — a server issuing without state is not automatically a vuln);
  - code issued without code_challenge / with a plain challenge -> low L1
    unconfirmed (PKCE is required for public clients in OAuth 2.1);
  - rejected = a note that the server is strict (not a finding).

Explicit domain: LIVE probing of the authorization server = the operator
(use --matrix as the plan); granular scope/consent audit = oauth_grant_audit;
playbook state live = exploit_playbooks oauth-state; JWT access token =
jwt_token_audit. Lab/authorised targets only.

Exit: 0 clean; 1 findings >= --fail-on (default medium);
2 input error / baseline control not established.

Usage:
  python tools/oauth_redirect_audit.py --canonical https://app.lab.local/callback --matrix
  python tools/oauth_redirect_audit.py --evidence capture.json --out findings.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from findings import make_finding, validate_finding, write_findings  # noqa: E402

SCHEMA = "secai.oauth-redirect-audit/1"
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_FILE_BYTES = 64 * 1024 * 1024

# OAuth params whose values are credentials — ALWAYS redacted in evidence
_OAUTH_SECRET_PARAMS = frozenset({
    "code", "access_token", "refresh_token", "id_token", "client_secret",
})

_DEFAULT_PORTS = {"http": 80, "https": 443}


def mask_oauth_value(value: str) -> str:
    """Deterministic marker in the style of tools/redact.py: a short hash so
    diffs across runs stay comparable without leaking the value."""
    h = hashlib.sha256(value.encode()).hexdigest()[:8]
    return f"[REDACTED sha256:{h}]"


def _redact_oauth_url(url: str) -> str:
    """Redact OAuth param values (code/token) in the query AND fragment;
    host/path untouched. Invalid URLs are left as is (no crash)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    changed = False

    def _mask_q(q: str) -> str:
        nonlocal changed
        if not q:
            return q
        pairs = parse_qsl(q, keep_blank_values=True)
        if not pairs:
            return q
        out = []
        for k, v in pairs:
            if k.lower() in _OAUTH_SECRET_PARAMS and v:
                changed = True
                out.append((k, mask_oauth_value(v)))
            else:
                out.append((k, v))
        return urlencode(out)

    new_q = _mask_q(parts.query)
    new_f = _mask_q(parts.fragment)
    if not changed:
        return url
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       new_q, new_f))


def _origin(url: str) -> "tuple[str, str, int] | None":
    """(scheme, host, effective port) of a URL; None when it cannot
    be parsed (empty host/scheme without netloc)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if not scheme or not host:
        return None
    port = parts.port
    if port is None:
        port = _DEFAULT_PORTS.get(scheme, 0)
    return scheme, host.lower(), port


def _location_params(location: str) -> "tuple[set[str], set[str]]":
    """(query keys, fragment keys) of a Location — the decision
    only uses KEYS, values are not read."""
    try:
        parts = urlsplit(location)
    except ValueError:
        return set(), set()
    qk = {k.lower() for k, _ in parse_qsl(parts.query,
                                          keep_blank_values=True)}
    fk = {k.lower() for k, _ in parse_qsl(parts.fragment,
                                          keep_blank_values=True)}
    return qk, fk


def _decision(probe: dict) -> str:
    """issued | rejected | other — from status + location."""
    status = probe.get("status")
    location = str(probe.get("location") or "")
    if not isinstance(status, int):
        return "other"
    if 300 <= status < 400 and location:
        qk, fk = _location_params(location)
        if {"code", "access_token", "id_token"} & (qk | fk):
            return "issued"
        if "error" in qk:
            return "rejected"
        return "other"
    if isinstance(status, int) and 400 <= status < 500:
        return "rejected"
    return "other"


def build_redirect_matrix(canonical: str) -> "list[dict]":
    """redirect_uri bypass variant matrix from the canonical URI (deterministic,
    zero network). Variants follow the RFC 3986 manipulation classes
    used by the internal reference (path/authority/case/scheme/param/fragment)."""
    o = _origin(canonical)
    if o is None or not canonical or o[0] not in _DEFAULT_PORTS:
        raise ValueError(
            f"canonical is not an absolute http(s) URL (scheme+host): "
            f"{canonical!r}")
    scheme, host, port = o
    parts = urlsplit(canonical)
    path = parts.path or "/"

    def _rebuild(*, new_scheme: str | None = None,
                 netloc: str | None = None,
                 new_path: str | None = None,
                 new_q: str | None = None,
                 new_frag: str | None = None) -> str:
        return urlunsplit((
            new_scheme or scheme,
            netloc if netloc is not None else parts.netloc,
            new_path if new_path is not None else path,
            new_q if new_q is not None else parts.query,
            new_frag if new_frag is not None else parts.fragment,
        ))

    rows: "list[dict]" = [
        {"id": "baseline", "class": "control", "redirect_uri": canonical,
         "note": "CONTROL: the canonical URI must be accepted & issue a code "
                 "before any variant can be claimed (fail-closed)"},
        {"id": "foreign-origin", "class": "redirect",
         "redirect_uri": "https://evil.example/cb",
         "note": "explicit foreign origin — accepted = code to the researcher"},
        {"id": "subdomain-suffix", "class": "redirect",
         "redirect_uri": f"https://{host}.evil.example{path}",
         "note": "canonical host as a prefix of an attacker subdomain"},
        {"id": "authority-confusion", "class": "redirect",
         "redirect_uri": f"https://{host}@evil.example{path}",
         "note": "canonical host becomes userinfo; real authority = evil"},
        {"id": "path-traversal", "class": "redirect",
         "redirect_uri": f"{canonical}/../../../evil.example",
         "note": "traversal — a lenient server may normalise outwards"},
        {"id": "prefix-concat", "class": "redirect",
         "redirect_uri": f"{canonical}evil.example",
         "note": "prefix-match: /callbackevil.example accepted"},
        {"id": "path-append", "class": "redirect",
         "redirect_uri": f"{canonical}/extra",
         "note": "path append (same-origin) — lax matching indicator"},
        {"id": "case-host", "class": "redirect",
         "redirect_uri": _rebuild(netloc=host.upper()
                                  + (f":{port}" if parts.port else "")),
         "note": "case host"},
        {"id": "case-path", "class": "redirect",
         "redirect_uri": _rebuild(new_path=path.upper()),
         "note": "case path"},
        {"id": "trailing-slash", "class": "redirect",
         "redirect_uri": f"{canonical}/",
         "note": "trailing slash — normalisation may be legitimate"},
        {"id": "trailing-qmark", "class": "redirect",
         "redirect_uri": f"{canonical}?",
         "note": "empty question mark"},
        {"id": "param-injection", "class": "redirect",
         "redirect_uri": f"{canonical}?next=https://evil.example",
         "note": "extra param — check passthrough to the callback"},
        {"id": "fragment-injection", "class": "redirect",
         "redirect_uri": f"{canonical}#https://evil.example",
         "note": "fragment injection"},
        {"id": "encoded-fragment", "class": "redirect",
         "redirect_uri": f"{canonical}%23evil.example",
         "note": "encoded fragment — decoding on the server = bypass"},
        {"id": "http-downgrade", "class": "redirect",
         "redirect_uri": _rebuild(new_scheme="http"),
         "note": "http downgrade — code sent without TLS"},
        {"id": "explicit-default-port", "class": "redirect",
         "redirect_uri": _rebuild(netloc=f"{host}:{_DEFAULT_PORTS[scheme]}"),
         "note": "explicit default port (string matching indicator)"},
        {"id": "other-port", "class": "redirect",
         "redirect_uri": _rebuild(netloc=f"{host}:8443"),
         "note": "another port (same host)"},
        {"id": "javascript-scheme", "class": "redirect",
         "redirect_uri": f"javascript://{host}{path}",
         "note": "javascript scheme — accepted = XSS class + code "
                 "theft (benign canary payload, no real script)"},
        {"id": "no-redirect-uri", "class": "behavior",
         "omit_params": ["redirect_uri"],
         "note": "redirect_uri omitted — does the server use a default? "
                 "(record the resulting location)"},
        {"id": "no-state", "class": "behavior",
         "omit_params": ["state"],
         "note": "state omitted — does the server still issue a code? "
                 "state validation = the client's duty (verify the callback)"},
        {"id": "no-pkce", "class": "behavior",
         "omit_params": ["code_challenge", "code_challenge_method"],
         "note": "PKCE omitted — code issued without a challenge?"},
        {"id": "plain-pkce", "class": "behavior",
         "set_params": {"code_challenge": "canaryverifiercanaryverifier",
                        "code_challenge_method": "plain"},
         "note": "plain challenge method accepted (downgrade from S256)"},
        {"id": "implicit", "class": "flow",
         "set_params": {"response_type": "token"},
         "note": "implicit flow — access_token in the fragment (deprecated "
                 "OAuth 2.1)"},
        {"id": "code-replay", "class": "replay",
         "note": "exchange the SAME code >= 2x at the token endpoint — "
                 "a second success = single use not enforced"},
    ]
    return rows


def _probe_matches_matrix(probe: dict, matrix: "list[dict]") -> "dict | None":
    """Match an evidence probe to a matrix row (by id first, then by
    exact redirect_uri). None when unrecognised."""
    pid = str(probe.get("id") or "")
    for row in matrix:
        if row["id"] == pid:
            return row
    purl = str(probe.get("redirect_uri") or "")
    if purl:
        for row in matrix:
            if row.get("redirect_uri") and row["redirect_uri"] == purl:
                return row
    return None


def _f(tool_title: str, sev: str, cwe: str | None, desc: str, rec: str,
       probe: dict, verdict: int, status: str, confidence: float,
       canonical_origin: str) -> dict:
    loc = _redact_oauth_url(str(probe.get("location") or ""))
    ruri = _redact_oauth_url(str(probe.get("redirect_uri") or ""))
    req = (f"GET authorize?redirect_uri={ruri}"
           + (f"&response_type={probe.get('response_type')}"
              if probe.get("response_type") else ""))
    return make_finding(
        tool="oauth_redirect_audit",
        title=tool_title,
        severity=sev,
        description=desc,
        recommendation=rec,
        cwe=cwe,
        target_url=canonical_origin,
        param=str(probe.get("id") or ""),
        request=req,
        response=f"status={probe.get('status')} location={loc}",
        poc=f"redirect_uri={ruri} -> status {probe.get('status')}; "
            f"location carries the code/token to the directed origin",
        evidence_kind="request-response",
        confidence=confidence,
        status=status,
        verdict=verdict,
        extra={"canonical": canonical_origin},
    )


def audit_evidence(evidence: dict,
                   canonical: str | None) -> "tuple[list[dict], dict, list[str]]":
    """Classify evidence -> (findings, stats, notes). Fail-closed:
    baseline control not proven -> ValueError (the caller exits
    exit 2)."""
    notes: "list[str]" = []
    stats: dict = {"probes": 0, "issued": 0, "rejected": 0, "other": 0}

    probes = evidence.get("probes")
    if not isinstance(probes, list) or not probes:
        raise ValueError("evidence.probes empty / not an array — nothing "
                         "to audit (fail-closed)")
    matrix = build_redirect_matrix(canonical) if canonical else []
    matrix_ids = {r["id"] for r in matrix}

    base = None
    for p in probes:
        if isinstance(p, dict) and str(p.get("id") or "") == "baseline":
            base = p
            break
    if base is None:
        raise ValueError(
            "control probe id='baseline' must be present in evidence.probes — "
            "a differential without a control is invalid (fail-closed)")
    if _decision(base) != "issued":
        raise ValueError(
            "baseline control did not issue a code (status "
            f"{base.get('status')}) — the probe environment does not match "
            "the assumptions, nothing can be claimed (fail-closed)")

    can_uri = str(canonical or base.get("redirect_uri") or "")
    can_o = _origin(can_uri)
    if can_o is None:
        raise ValueError(
            "canonical origin cannot be determined from baseline/"
            "--canonical (fail-closed)")
    can_origin_str = f"{can_o[0]}://{can_o[1]}"
    if can_o[2] != _DEFAULT_PORTS.get(can_o[0]):
        can_origin_str += f":{can_o[2]}"

    findings: "list[dict]" = []
    for probe in probes:
        if not isinstance(probe, dict):
            notes.append("probes element is not an object — skipped")
            continue
        stats["probes"] += 1
        pid = str(probe.get("id") or "")
        status = probe.get("status")
        if not isinstance(status, int):
            notes.append(f"probe {pid!r}: status is not an integer — "
                         "skipped (fail-closed)")
            stats["other"] += 1
            continue
        decision = _decision(probe)
        stats[decision] += 1
        row = _probe_matches_matrix(probe, matrix) if matrix else None
        if matrix and row is None:
            notes.append(f"probe id={pid!r} is not in the canonical "
                         "matrix — classified generically, origin-based")

        loc_origin = _origin(str(probe.get("location") or "")) \
            if decision == "issued" else None
        # Only redirect-variant probes may trigger redirect-direction
        # findings: matrix rows of the redirect class, OR evidence that
        # sent a redirect_uri DIFFERENT from canonical. Behavior/flow
        # probes that send the exact canonical URI (state/PKCE/
        # implicit) are not lax findings (anti-FP).
        p_uri = str(probe.get("redirect_uri") or "")
        is_redirect_probe = (
            (row is not None and row["class"] == "redirect")
            or (bool(p_uri) and p_uri != can_uri))

        if pid == "baseline" or (row and row["class"] == "control"):
            continue  # control — not a finding

        if (decision == "issued" and loc_origin is not None
                and is_redirect_probe):
            # "accepted" means the code FOLLOWS the redirect_uri the
            # probe sent: location origin AND path == the probe's
            # redirect_uri. A server normalising back to canonical = not
            # acceptance of the variant (not a finding).
            try:
                probe_parts = urlsplit(str(probe.get("redirect_uri") or ""))
                loc_parts = urlsplit(str(probe.get("location") or ""))
            except ValueError:
                probe_parts = loc_parts = None
            probe_uri_o = _origin(str(probe.get("redirect_uri") or ""))
            honored = (
                probe_parts is not None and loc_parts is not None
                and probe_uri_o is not None and loc_origin == probe_uri_o
                and (loc_parts.path or "/") == (probe_parts.path or "/"))
            if not honored:
                notes.append(
                    f"probe {pid!r}: location does not follow the variant "
                    "redirect_uri (server normalises/rejects) — not a finding")
            else:
                foreign = loc_origin != can_o
                scheme = loc_origin[0]
                if scheme == "javascript":
                    findings.append(_f(
                        "javascript-scheme redirect_uri accepted — code "
                        "issued to a non-http URI (XSS class + code theft "
                        "code)",
                        "high", "CWE-601",
                        "The authorization server accepts a redirect_uri with "
                        "the javascript scheme and puts the code in it.",
                        "Reject redirect_uris whose scheme is not https "
                        "(exact match on registered URIs); list the "
                        "exact URIs per client.",
                        probe, 3, "confirmed", 0.95, can_origin_str))
                elif foreign:
                    desc = ("The server accepts a redirect_uri variant that "
                            "ends at an origin other than canonical and "
                            "puts the code there — the authorization code "
                            "can be intercepted by a third party.")
                    if scheme == "http":
                        desc += (" This variant is also cleartext (http) — "
                                 "the code is sent without TLS.")
                    findings.append(_f(
                        f"cross-origin redirect_uri accepted ({pid or '?'}"
                        "): code issued to an origin other than canonical",
                        "high", "CWE-601",
                        desc,
                        "Validate redirect_uri by exact string match against "
                        "registered URIs (no prefix/normalisation); reject "
                        "variants and log the attempts.",
                        probe, 3, "confirmed", 0.95, can_origin_str))
                else:
                    findings.append(_f(
                        f"same-origin redirect_uri variant accepted "
                        f"({pid or '?'}"
                        ") — indicates loose matching",
                        "low", "CWE-601",
                        "The same-origin variant is accepted as is (not "
                        "normalised to canonical) — a prefix/"
                        "fuzzy-matching indicator; impact is limited because the origin "
                        "stays the same.",
                        "Introduce exact matching; verify that this variant "
                        "is really not requested by a legitimate client.",
                        probe, 1, "unconfirmed", 0.6, can_origin_str))
        if decision == "issued" and (
                pid == "implicit"
                or str(probe.get("response_type") or "") == "token"):
            qk, fk = _location_params(str(probe.get("location") or ""))
            if "access_token" in (qk | fk):
                findings.append(_f(
                    "implicit flow enabled — access_token in Location "
                    "(fragment/query)",
                    "medium", "CWE-319",
                    "response_type=token accepted: the access token leaves in "
                    "the URL (fragment) — leaks via history, Referer and logs.",
                    "Disable the implicit flow on the authorization server "
                    "(deprecated in OAuth 2.1); use authorization-code + "
                    "PKCE.",
                    probe, 3, "confirmed", 0.9, can_origin_str))
        if decision == "issued" and pid == "no-state":
            findings.append(_f(
                "code issued without a state parameter",
                "info", None,
                "The authorization server issues a code without state. "
                "State validation is the client's duty — this finding "
                "flags the need to verify the callback, not a server "
                "server.",
                "Make sure the client callback rejects codes whose state is "
                "not bound to the session (the oauth-state playbook tests this "
                "live).",
                probe, 1, "unconfirmed", 0.6, can_origin_str))
        if decision == "issued" and pid in ("no-pkce", "plain-pkce"):
            which = ("without code_challenge" if pid == "no-pkce"
                     else "with the plain challenge method")
            findings.append(_f(
                f"code issued {which} (PKCE not enforced)",
                "low", None,
                "The authorization server accepts a code request " + which +
                ". For public clients, PKCE (S256) is required in OAuth 2.1 — "
                "without it, code interception is possible.",
                "Enforce PKCE S256 for every public client; reject "
                "plain.",
                probe, 1, "unconfirmed", 0.6, can_origin_str))

    for ex in evidence.get("exchanges") or []:
        if not isinstance(ex, dict):
            continue
        attempts = ex.get("attempts")
        if (isinstance(attempts, list) and len(attempts) >= 2
                and all(isinstance(a, int) for a in attempts[:2])
                and attempts[0] == 200 and attempts[1] == 200):
            findings.append(make_finding(
                tool="oauth_redirect_audit",
                title="authorization code can be exchanged again "
                      "(single use not enforced)",
                severity="high",
                description="The same code is accepted by the token endpoint "
                            "several times (all 200) — a stolen code "
                            "can still be exchanged after legitimate use.",
                recommendation="Enforce single use: the second code must be "
                               "rejected (invalid_grant) and the tokens "
                               "issued through the first use "
                               "revoked.",
                cwe="CWE-294",
                target_url=can_origin_str,
                param=str(ex.get("id") or "code-replay"),
                request="POST token? grant_type=authorization_code "
                        "(same code, exchanged 2x)",
                response=f"attempts={attempts[:2]}",
                poc="first exchange 200, second exchange 200 — "
                    "replay succeeded",
                evidence_kind="request-response",
                confidence=0.95,
                status="confirmed",
                verdict=3,
                extra={"canonical": can_origin_str},
            ))
        else:
            notes.append("the code-replay exchange does not match the successful "
                         "replay pattern (2x 200) — not a finding")

    # deterministic: sort by severity desc then title
    findings.sort(key=lambda f: (-SEV_ORDER.get(f["severity"], 0),
                                 f["title"], f["param"]))
    for f in findings:
        errs = validate_finding(f)
        if errs:
            raise ValueError(f"invalid finding (internal): {errs}")
    return findings, stats, notes


def _load_json(path: str, label: str) -> dict:
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"{label} does not exist: {path}")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{label} exceeds size limit: {path}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} corrupt JSON: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a JSON object: {path}")
    return data


def _parse_args(argv: "list[str] | None") -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="OFFLINE audit of OAuth2 redirect_uri validation from "
                    "probe evidence — zero network (#0983)")
    ap.add_argument("--evidence", help="operator probe capture JSON")
    ap.add_argument("--canonical",
                    help="registered canonical redirect_uri (required for "
                         "--matrix; optional for --evidence — "
                         "falls back to the baseline)")
    ap.add_argument("--matrix", action="store_true",
                    help="print the probe matrix from --canonical (a plan, "
                         "no network)")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), default="medium")
    ap.add_argument("--out", default="findings.json")
    return ap.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    args = _parse_args(argv)

    if args.matrix:
        if not args.canonical:
            print(json.dumps({"schema": SCHEMA,
                              "error": "--matrix needs --canonical"}),
                  file=sys.stderr)
            return 2
        try:
            rows = build_redirect_matrix(args.canonical)
        except ValueError as exc:
            print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
                  file=sys.stderr)
            return 2
        doc = {"schema": SCHEMA, "mode": "matrix",
               "canonical": args.canonical, "matrix": rows,
               "note": "probe plan — send it yourself in an authorised lab, "
                       "save the results as --evidence"}
        Path(args.out).write_text(
            json.dumps(doc, indent=2, ensure_ascii=False),
            encoding="utf-8")
        print(f"[oauth_redirect_audit] matrix of {len(rows)} probes -> "
              f"{args.out}")
        return 0

    if not args.evidence:
        print(json.dumps({"schema": SCHEMA,
                          "error": "needs --evidence or --matrix"}),
              file=sys.stderr)
        return 2
    try:
        evidence = _load_json(args.evidence, "evidence")
        findings, stats, notes = audit_evidence(evidence, args.canonical)
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    threshold = SEV_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEV_ORDER.get(f["severity"], 0) >= threshold]
    meta = {"schema": SCHEMA, "mode": "evidence",
            "target": evidence.get("target", ""), "stats": stats,
            "notes": notes, "requests": 0}
    write_findings(args.out, findings, meta)
    print(f"[oauth_redirect_audit] probes={stats['probes']} "
          f"(issued={stats['issued']} rejected={stats['rejected']} "
          f"other={stats['other']}) findings={len(findings)} -> "
          f"{args.out}")
    for n in notes:
        print(f"  note: {n}")
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
