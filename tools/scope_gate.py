"""[SAFETY: read-only] scope_gate — asset scope check gate BEFORE any
request.

Question answered: "may this asset be tested under the program policy?"
Testing the wrong asset = the report is closed / a program ban is possible. The scope
check must happen BEFORE the first request.

Concept from awarexone/Agentic-Bug-Hunter (MIT) — a deterministic scope checker
that asserts "out-of-scope traffic executed = 0". Built from scratch
WITHOUT copying code from that repo: the canonical parser, anchored wildcard
matching (anchored suffix) and CIDR via stdlib are written in-house here.

Read-only, ZERO network: input = JSON policy export + asset list.

Policy shape (JSON):
  {
    "program": "program-name",                  // optional
    "in_scope":  ["target.com",
                  {"asset": "*.target.com", "type": "wildcard"},
                  {"asset": "10.0.0.0/24", "type": "cidr"}],
    "out_of_scope": [{"asset": "staging.target.com"}]
  }
  - entries may be plain strings or objects with a recognised asset field
    (asset/identifier/asset_identifier/name/endpoint/target/uri/host)
    + an optional type (type/asset_type/category).
  - UNrecognised shapes/entries/types -> exit 2 (fail-closed): a policy
    that cannot be assessed must not guess. in_scope may be absent in the
    parser (an out_of_scope-only claim still means something for aggregate), but
    the GATE refuses to run without a single in-scope rule (exit 2) — being
    unable to allow anything does not mean silently denying everything.

Matching semantics (deterministic, fail-closed):
  - "*.target.com"  -> subdomains only: NOT the apex, NOT evil-target.com
  - "target.com"    -> exactly that host only
  - an exact out-of-scope covers the host AND its subdomains (forbidding it forbids
    its branches); an out-of-scope wildcard stays anchored (*.staging.tld does not
    cover the apex staging.tld)
  - "api.target.com:8443"  -> a rule with a port restriction (narrows)
  - "target.com/api/"      -> a rule with a path restriction (narrows,
                               segment boundary: /api does not match /apixyz)
  - "10.0.0.0/24", "2001:db8::/32" -> CIDR via stdlib ipaddress; single IP
                               = /32. Ambiguous IP encodings (decimal/hex/octal)
                               are rejected by stdlib -> fail-closed.
  - non-ASCII/odd-character hostnames/backslash/trailing-URL tricks,
    non-http(s) schemes, empty labels, "0x..." labels -> INVALID asset.
  - a wildcard above a public suffix ("*.com") -> POLICY ERROR, not ignored.
  - deny wins: out-of-scope rules are evaluated BEFORE in-scope.

Verdict per asset:
  IN-SCOPE      : an in-scope rule matches (and no OOS hit).
  OUT-OF-SCOPE  : hits an out-of-scope rule -> HIGH finding (do not test!).
  NOT-IN-SCOPE  : parsable but no in-scope rule matches ->
                  fail-closed MEDIUM finding (not yet proven allowed).
  INVALID       : the asset shape cannot be parsed -> HIGH finding (do not test).

Usage:
  python tools/scope_gate.py --policy policy.json --check dev.target.com
  python tools/scope_gate.py --policy policy.json --explain https://api.target.com/v2
  python tools/scope_gate.py --policy policy.json --check-file urls.txt --out gate.json
Exit: 0 = every asset in-scope; 1 = there are findings (per --fail-on); 2 = policy/
input error (fail-closed).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Optional, Union
from urllib.parse import urlsplit

SCHEMA = "secai.scope-gate/1"
TOOL = "scope_gate"

# --- fail-closed exception ---------------------------------------------------


class PolicyError(ValueError):
    """Policy/input cannot be assessed — rejected hard (exit 2), not guessed."""


class DangerousPatternError(PolicyError):
    """Patterns that are DANGEROUS if misread (wildcard above a public
    suffix, single-label, or stray placement) — always raised even when
    the entry is untyped: rejecting the whole policy is safer than
    skipping it with a record and risking a widened scope."""


# --- policy normalisation tables ---------------------------------------------

# Entry object fields that may carry an asset identifier (order = priority).
ASSET_FIELDS = ("asset", "identifier", "asset_identifier", "name",
                "endpoint", "target", "uri", "host")
# Fields that may carry an asset type declaration.
TYPE_FIELDS = ("type", "asset_type", "category")
# Recognised NETWORK asset types (normalised lowercase). Entries of
# these types are expected to be parsable hosts/URLs/IPs; a failed
# parse = export anomaly -> PolicyError (a human must assess).
NETWORK_TYPES = {
    "url", "domain", "hostname", "host", "wildcard", "api", "web", "ip",
    "ipv4", "ipv6", "cidr", "range",
}
# Recognised NON-NETWORK asset types (store app ids, binaries, hardware,
# smart contracts, etc. — common shapes of bug bounty platform exports). Their
# asset strings are NOT hosts: "com.wolt.android" looks like a domain but is not a hostname,
# so it is NEVER turned into a rule — skipped AND RECORDED (skipped), not
# silent and not an error. Other types that fail to parse (prose like "All other
# assets") are skipped and recorded too.
NON_NETWORK_TYPES = {
    "apple_store_app_id", "google_play_app_id", "windows_app_store_app_id",
    "testflight", "other_apk", "other_ipa", "downloadable_executables",
    "hardware", "source_code", "smart_contract", "ai_model",
    "android", "ios", "app", "application",
}
# "other" = lenient: parsed when it looks like a network asset, otherwise skipped
# and recorded. Values outside these three sets = unknown shape -> PolicyError.
LENIENT_TYPES = {"other"}
KNOWN_TYPES = NETWORK_TYPES | NON_NETWORK_TYPES | LENIENT_TYPES

# ASCII hostname charset after lowercasing. Anything else (unicode homoglyphs,
# %, spaces, underscore, '*') = not an assessable hostname -> rejected.
_HOSTNAME_CHARS = re.compile(r"^[a-z0-9._-]+$")
# Forbidden URL characters: control chars (NUL/CR/LF/TAB), space, DEL/C1, backslash.
# Backslash matters: browsers/curl treat "\" as "/" while
# urlsplit does not — "https://target.com\\@evil.com" could pass the wrong host.
_FORBIDDEN_CHARS = re.compile(r"[\x00-\x20\x7f-\x9f\\]")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_ALLOWED_SCHEMES = {"http", "https"}

# Pragmatic public suffixes rejected for wildcards (not the full PSL —
# a guard against the common "*.com"/"*.co.uk" footgun that pulls in a whole TLD).
_PUBLIC_SUFFIXES = {
    "com", "net", "org", "io", "co", "dev", "app", "xyz", "info", "biz",
    "me", "ai", "gov", "edu", "mil", "int", "eu", "us", "uk", "de", "fr",
    "nl", "ru", "cn", "jp", "in", "br", "au", "ca", "es", "it", "se", "no",
    "fi", "pl", "id", "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au",
    "net.au", "org.au", "co.jp", "co.nz", "com.br", "co.in", "com.cn",
    "com.mx", "com.tr", "co.za", "com.sg", "com.hk", "com.tw", "or.id",
    "web.id", "co.id",
}

# Rule type: canonical dict produced by the parser.
#   domain: {"kind": "domain", "raw": str, "wild": bool, "base": str,
#            "port": int|None, "path": str|None, "type": str|None}
#   ip:     {"kind": "ip", "raw": str, "network": IPv4Network|IPv6Network,
#            "type": str|None}
Rule = dict


# --- canonical parser (ONE parser for every decision) -----------------------


def _try_ip_network(text: str) -> Optional[Union[ipaddress.IPv4Network,
                                                 ipaddress.IPv6Network]]:
    """ip_network for an IP/CIDR literal, or None. Wildcards are not IPs.

    stdlib ipaddress rejects ambiguous forms (decimal/hex/octal/short),
    so "134744072"/"0x7f.0.0.1" fail automatically -> None -> fail-closed.
    """
    if not text or "*" in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _clean_host(host: str) -> Optional[str]:
    """Hostname normalisation: trailing FQDN dot, ASCII charset, valid labels.

    Returns the clean host, or None when its shape cannot be assessed
    (empty label, stray charset, hex label, etc) — the caller fails closed.
    """
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or not _HOSTNAME_CHARS.match(host):
        return None
    labels = host.split(".")
    if "" in labels:  # empty label: leading/double dot (trailing already stripped)
        return None
    if any(lab.startswith("0x") for lab in labels):  # hex IP encoding
        return None
    return host


def _parse_asset(asset: str) -> Optional[dict]:
    """Parse ONE asset (host/URL/IP) of any shape into a canonical target.

    Returns:
      {"kind": "domain", "host": str, "port": int|None, "path": str,
       "scheme": str}
      {"kind": "ip", "ip": IPv4Address|IPv6Address, "port": int|None}
    or None when the asset is empty/malformed/ambiguous/unsupported (fail-closed).
    """
    if not isinstance(asset, str) or not asset.strip():
        return None
    s = asset.strip()
    if _FORBIDDEN_CHARS.search(s):
        return None

    port: Optional[int] = None
    path = "/"
    scheme = "https"

    if "://" in s:
        try:
            parts = urlsplit(s)
            hostname = parts.hostname  # ValueError for a broken netloc
            p_port = parts.port
        except ValueError:
            return None
        if parts.scheme not in _ALLOWED_SCHEMES or not hostname:
            return None
        if p_port is not None and not 1 <= p_port <= 65535:
            return None  # port 0 / stray -> invalid
        host_raw = hostname
        if p_port is not None:
            port = p_port
        scheme = parts.scheme
        path = parts.path or "/"
    else:
        # No scheme. A ':' can mean a bare IPv6 or host:port.
        if ":" in s:
            try:
                ip = ipaddress.ip_address(s)  # bare IPv6 "2001:db8::1"
                return {"kind": "ip", "ip": ip, "port": None}
            except ValueError:
                host_raw, _, port_s = s.rpartition(":")
                if not _PORT_RE.match(port_s) or not (1 <= int(port_s) <= 65535):
                    return None  # ambiguous shape -> fail-closed
                port = int(port_s)
        elif "/" in s:
            if _try_ip_network(s) is not None:
                return None  # CIDR asset = a range, not a concrete asset -> invalid
            host_raw, _, rest = s.partition("/")
            path = "/" + rest
        else:
            host_raw = s

    # IPv6 host (in a URL urlsplit has already stripped the square brackets).
    if ":" in host_raw:
        try:
            ip = ipaddress.IPv6Address(host_raw)
        except ValueError:
            return None
        return {"kind": "ip", "ip": ip, "port": port}

    # IPv4: last label numeric -> must pass IPv4Address, else INVALID
    # (closes almost-IP forms such as "10.0.0.999" and ambiguous encodings).
    if host_raw.rpartition(".")[2].isdecimal():
        try:
            ip = ipaddress.IPv4Address(host_raw)
        except ValueError:
            return None
        return {"kind": "ip", "ip": ip, "port": port}

    host = _clean_host(host_raw)
    if host is None:
        return None
    return {"kind": "domain", "host": host, "port": port, "path": path,
            "scheme": scheme}


def _parse_path(raw_path: str, raw: str) -> str:
    """Normalise a rule's path restriction; reject stray shapes (PolicyError)."""
    p = raw_path.strip()
    if not p.startswith("/"):
        raise PolicyError(f"rule path must start with '/': {raw!r}")
    # platform-export style "target.com/help/*" -> equivalent to "/help/".
    if p.endswith("/*"):
        p = p[:-1]
    if "*" in p:
        raise PolicyError(f"wildcard in the middle of a path is not supported: {raw!r}")
    if not p.endswith("/"):
        p += "/"  # segment boundary: "/api" is identical to "/api/"
    return p


def _parse_rule(raw: str, side: str, declared_type: Optional[str]) -> Rule:
    """Parse ONE policy entry into a canonical rule.

    Every shape failure = PolicyError (exit 2 fail-closed): a rule that
    cannot be assessed must not be skipped silently nor guessed.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise PolicyError(f"{side} entry empty / not a string")
    p = raw.strip().lower()
    if _FORBIDDEN_CHARS.search(p):
        raise PolicyError(f"{side} entry contains forbidden characters: {raw!r}")

    if "://" in p:
        scheme, _, rest = p.partition("://")
        if scheme not in _ALLOWED_SCHEMES:
            raise PolicyError(
                f"{side} rule scheme must be http/https: {raw!r}")
        p = rest
        if "@" in p:
            raise PolicyError(
                f"{side} rule must not carry userinfo '@': {raw!r}")

    # IP / CIDR first — before "/" is treated as a path separator (CIDR uses "/").
    net = _try_ip_network(p)
    if net is not None:
        if "/" in p and p.count("/") > 1:
            raise PolicyError(f"invalid CIDR form: {raw!r}")
        return {"kind": "ip", "raw": raw.strip(), "network": net,
                "type": declared_type}

    host_port, sep, rest = p.partition("/")
    path = _parse_path("/" + rest, raw) if sep else None

    host = host_port
    port: Optional[int] = None
    if ":" in host:
        host, _, port_s = host.rpartition(":")
        if not _PORT_RE.match(port_s) or not (1 <= int(port_s) <= 65535):
            raise PolicyError(f"invalid rule port: {raw!r}")
        port = int(port_s)
        if not host:
            raise PolicyError(f"{side} rule without a host: {raw!r}")

    # An IP carrying a port/path: unsupported shape -> rejected hard
    # (its port/path is not silently dropped).
    net = _try_ip_network(host)
    if net is not None:
        if port is not None or path is not None:
            raise PolicyError(
                f"port/path not supported on IP rules: {raw!r}")
        return {"kind": "ip", "raw": raw.strip(), "network": net,
                "type": declared_type}

    wild = False
    if host.startswith("*."):
        wild = True
        base = host[2:]
        if not base or "*" in base:
            raise DangerousPatternError(
                f"invalid wildcard form: {raw!r}")
        host = base
    elif "*" in host:
        raise DangerousPatternError(
            f"wildcards may only start with '*.' — rejected: {raw!r}")

    host = _clean_host(host)
    if host is None:
        raise PolicyError(f"invalid rule host form: {raw!r}")
    if wild:
        if "." not in host:
            raise DangerousPatternError(
                f"single-label wildcard rejected: {raw!r} — it would "
                f"pull in a whole TLD")
        if host in _PUBLIC_SUFFIXES:
            raise DangerousPatternError(
                f"wildcard above public suffix {host!r} rejected: {raw!r} — "
                f"it would pull the whole suffix into scope")
    return {"kind": "domain", "raw": raw.strip(), "wild": wild, "base": host,
            "port": port, "path": path, "type": declared_type}


# --- policy reading ------------------------------------------------------


class ParsedPolicy:
    """Policy parse result: program identity + the rule lists of both sides
    + notes on skipped entries (non-network / unparsable)."""

    def __init__(self, path: str, program: str,
                 in_rules: list, out_rules: list,
                 skipped: Optional[list] = None) -> None:
        self.path = path
        self.program = program
        self.in_rules = in_rules
        self.out_rules = out_rules
        self.skipped = skipped or []


def _entry_asset(entry: object, side: str) -> tuple:
    """Extract (asset, declared_type) from one policy entry.

    An entry may be a plain string or an object with recognised fields. Anything else =
    unknown shape -> PolicyError (fail-closed, not ignored).
    """
    if isinstance(entry, str):
        return entry, None
    if isinstance(entry, dict):
        for field in ASSET_FIELDS:
            value = entry.get(field)
            if isinstance(value, str) and value.strip():
                declared = None
                for tfield in TYPE_FIELDS:
                    tv = entry.get(tfield)
                    if isinstance(tv, str) and tv.strip():
                        declared = tv.strip().lower()
                        break
                if declared is not None and declared not in KNOWN_TYPES:
                    raise PolicyError(
                        f"unknown asset type {declared!r} on a "
                        f"{side}: {entry!r}")
                return value, declared
        raise PolicyError(
            f"{side} entry without a recognised asset field "
            f"({', '.join(ASSET_FIELDS)}): {entry!r}")
    raise PolicyError(f"unknown {side} entry shape: {entry!r}")


def parse_policy_file(path: str) -> ParsedPolicy:
    """Read + validate a JSON policy export. Shape failures = PolicyError.

    Entries of recognised non-network types (store app ids, smart contracts,
    etc.), or of type "other"/untyped that do not look like network assets, are
    SKIPPED AND RECORDED (policy.skipped) — not turned into baseless rules
    ("com.wolt.android" looks like a domain but is not a host) and not errors.
    Network-typed entries that fail to parse = export anomaly -> PolicyError.
    """
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"policy cannot be read {path!r}: {exc}") from exc
    except ValueError as exc:  # JSONDecodeError + UnicodeDecodeError
        raise PolicyError(f"policy is not valid JSON {path!r}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError(f"policy must be a JSON object, got "
                          f"{type(data).__name__}: {path!r}")

    program = data.get("program")
    if program is not None and not isinstance(program, str):
        raise PolicyError(f"field 'program' must be a string: {path!r}")

    # The parser validates the SHAPE: in_scope may be absent/empty (an
    # out_of_scope-only prohibition claim still means something — used by aggregate).
    # Content sufficiency is each tool's decision: the gate refuses to run without
    # a single in-scope rule (it cannot allow anything).
    in_raw = data.get("in_scope", [])
    if not isinstance(in_raw, list):
        raise PolicyError(f"'in_scope' must be a list: {path!r}")
    out_raw = data.get("out_of_scope", [])
    if not isinstance(out_raw, list):
        raise PolicyError(f"'out_of_scope' must be a list: {path!r}")

    in_rules: list = []
    out_rules: list = []
    skipped: list = []
    for side, entries, rules in (("in_scope", in_raw, in_rules),
                                 ("out_of_scope", out_raw, out_rules)):
        for entry in entries:
            asset, declared = _entry_asset(entry, side)
            if declared in NON_NETWORK_TYPES:
                skipped.append({"side": side, "asset": asset,
                                "type": declared, "reason": "non_network"})
                continue
            try:
                rule = _parse_rule(asset, side, declared)
            except DangerousPatternError:
                raise  # overbroad patterns are always rejected, whatever the type
            except PolicyError:
                if declared in NETWORK_TYPES:
                    raise  # an unassessable network asset claim = anomaly
                skipped.append({"side": side, "asset": asset,
                                "type": declared, "reason": "unparseable"})
                continue
            rules.append(rule)

    return ParsedPolicy(str(path), program or p.stem, in_rules, out_rules,
                        skipped)


# --- matching ---------------------------------------------------------------


def _path_matches(url_path: str, pattern_path: Optional[str]) -> bool:
    """Prefix match with segment boundaries: /api does not match /apixyz.
    Rules without a path (None or '/') match any path."""
    if not pattern_path or pattern_path == "/":
        return True
    up = url_path or "/"
    return up == pattern_path[:-1] or up.startswith(pattern_path)


def _rule_matches(rule: Rule, target: dict) -> bool:
    """Match a rule against the asset's canonical target (host+port+path / IP)."""
    if rule["kind"] == "ip":
        if target["kind"] != "ip":
            return False
        return target["ip"] in rule["network"]

    if target["kind"] != "domain":
        return False
    host = target["host"]
    if rule["wild"]:
        if not host.endswith("." + rule["base"]):
            return False  # anchored: subdomains only, not the apex
    elif host != rule["base"]:
        return False
    eff_port = target["port"]
    if eff_port is None:
        eff_port = 443 if target["scheme"] == "https" else 80
    if rule["port"] is not None and rule["port"] != eff_port:
        return False
    if not _path_matches(target["path"], rule["path"]):
        return False
    return True


def _exclusion_matches(rule: Rule, target: dict) -> bool:
    """Match an OUT-OF-SCOPE rule.

    Exact forbids the host AND its subdomains (forbidding it forbids its branches —
    "blog.target.com" also blocks "cdn.blog.target.com", which would otherwise
    pass an in-scope wildcard). Wildcards stay anchored (*.staging does not
    cover the apex staging)."""
    if rule["kind"] == "ip":
        return (target["kind"] == "ip" and target["ip"] in rule["network"])
    if target["kind"] != "domain":
        return False
    host = target["host"]
    if rule["wild"]:
        if not host.endswith("." + rule["base"]):
            return False
    elif host != rule["base"] and not host.endswith("." + rule["base"]):
        return False
    if rule["port"] is not None:
        eff = target["port"]
        if eff is None:
            eff = 443 if target["scheme"] == "https" else 80
        if eff != rule["port"]:
            return False
    if not _path_matches(target["path"], rule["path"]):
        return False
    return True


def evaluate(policy: ParsedPolicy, asset: str) -> dict:
    """One deterministic scope decision + rule attribution.

    Returns a dict: asset, kind (domain/ip/invalid), verdict
    (IN_SCOPE/OUT_OF_SCOPE/NOT_IN_SCOPE/INVALID), matched_rule, rule_side,
    reason, severity (None/high/medium), finding (dict|None).

    Deny wins: out-of-scope is evaluated before in-scope. Anything not
    proven in-scope = no permission (fail-closed).
    """
    target = _parse_asset(asset)
    if target is None:
        return {
            "asset": asset, "kind": "invalid", "verdict": "INVALID",
            "matched_rule": None, "rule_side": None,
            "reason": ("empty/malformed/ambiguous asset (odd scheme, ambiguous IP "
                       "encoding, forbidden characters) — fail-closed, "
                       "do not test"),
            "severity": "high",
            "finding": {"kind": "invalid_asset", "severity": "high"},
        }

    if target["kind"] == "ip":
        kind = "ip"
        desc = str(target["ip"])
    else:
        kind = "domain"
        desc = target["host"] + (
            f":{target['port']}" if target["port"] is not None else "")
        if target["path"] != "/":
            desc += target["path"]

    for rule in policy.out_rules:
        if _exclusion_matches(rule, target):
            return {
                "asset": asset, "kind": kind, "verdict": "OUT_OF_SCOPE",
                "matched_rule": rule["raw"], "rule_side": "out_of_scope",
                "reason": (f"{desc} hits out-of-scope rule "
                           f"{rule['raw']!r} — DO NOT TEST"),
                "severity": "high",
                "finding": {"kind": "out_of_scope", "severity": "high"},
            }

    for rule in policy.in_rules:
        if _rule_matches(rule, target):
            return {
                "asset": asset, "kind": kind, "verdict": "IN_SCOPE",
                "matched_rule": rule["raw"], "rule_side": "in_scope",
                "reason": f"{desc} matches in-scope rule {rule['raw']!r}",
                "severity": None, "finding": None,
            }

    return {
        "asset": asset, "kind": kind, "verdict": "NOT_IN_SCOPE",
        "matched_rule": None, "rule_side": None,
        "reason": (f"{desc} matches no in-scope rule — "
                   f"not yet proven allowed (fail-closed), do not test "
                   f"before the policy is clarified"),
        "severity": "medium",
        "finding": {"kind": "not_in_scope", "severity": "medium"},
    }


# --- CLI ----------------------------------------------------------------------


def _read_asset_file(path: str) -> list:
    """Read a one-per-line asset list; empty lines are skipped."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"asset file cannot be read {path!r}: {exc}") from exc
    return [ln.strip() for ln in text.splitlines() if ln.strip()]


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description=("Deterministic scope gate: check assets against a "
                     "JSON policy export before any request. "
                     "ZERO network."))
    parser.add_argument("--policy", required=True,
                        help="JSON policy export path (in_scope/out_of_scope)")
    parser.add_argument("--check", nargs="+", metavar="ASSET",
                        help="assets to check (domain/URL/IP, multiple allowed)")
    parser.add_argument("--explain", nargs="+", metavar="ASSET",
                        help="like --check + show which rule hit")
    parser.add_argument("--check-file", metavar="FILE",
                        help="asset list file, one per line")
    parser.add_argument("--out", metavar="FILE",
                        help="write the JSON evidence to a file")
    parser.add_argument("--json", action="store_true",
                        help="print JSON to stdout")
    parser.add_argument("--fail-on", choices=("any", "high"), default="any",
                        help="exit-1 threshold: any = all findings (default), "
                             "high = high findings only")
    args = parser.parse_args(argv)

    if args.check and args.explain:
        parser.error("--check and --explain are mutually exclusive")
    if not args.check and not args.explain and not args.check_file:
        parser.error("needs --check ASSET / --explain ASSET / --check-file FILE")

    try:
        policy = parse_policy_file(args.policy)
        if not policy.in_rules:
            raise PolicyError(
                f"policy {args.policy!r} has no in-scope rule at all "
                f"— the gate cannot allow anything, refuse "
                f"(fail-closed) rather than silently denying every asset")
        assets = list(args.explain or args.check or [])
        if args.check_file:
            assets.extend(_read_asset_file(args.check_file))
        if not assets:
            parser.error("no assets to check")
    except PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    results = [evaluate(policy, a) for a in assets]
    findings = [r["finding"] | {"asset": r["asset"], "verdict": r["verdict"],
                                "matched_rule": r["matched_rule"],
                                "reason": r["reason"]}
                for r in results if r["finding"]]
    in_count = sum(1 for r in results if r["verdict"] == "IN_SCOPE")

    # Unparsable policy entries are SKIPPED — a real enforcement limitation
    # (e.g. the prose "All other assets" cannot be modelled): raise it
    # as a policy-level finding so it must be reviewed, not silently lost.
    suspicious = [s for s in policy.skipped if s["reason"] == "unparseable"]
    if suspicious:
        detail = "; ".join(f"{s['side']}:{s['asset']!r}"
                           for s in suspicious[:5])
        findings.append({
            "kind": "policy_skipped_unparseable", "severity": "medium",
            "asset": f"{len(suspicious)} unparsable policy entries",
            "verdict": "POLICY_WARNING", "matched_rule": None,
            "reason": (f"policy entries skipped (cannot be parsed) — "
                       f"review the export: {detail}"
                       + (" ..." if len(suspicious) > 5 else "")),
        })

    threshold_severities = {"any": {"high", "medium"}, "high": {"high"}}
    breached = any(f["severity"] in threshold_severities[args.fail_on]
                   for f in findings)
    exit_code = 1 if breached else 0

    evidence = {
        "schema": SCHEMA,
        "tool": TOOL,
        "policy": args.policy,
        "program": policy.program,
        "fail_on": args.fail_on,
        "checked": len(results),
        "in_scope_count": in_count,
        "finding_count": len(findings),
        "skipped_count": len(policy.skipped),
        "skipped": policy.skipped,
        "results": results,
        "findings": findings,
        "exit": exit_code,
    }

    if args.out:
        try:
            Path(args.out).write_text(
                json.dumps(evidence, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: evidence could not be written {args.out!r}: {exc}",
                  file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(evidence, indent=2, ensure_ascii=False))
    else:
        show_rule = args.explain is not None
        for r in results:
            if r["verdict"] == "IN_SCOPE":
                line = f"IN-SCOPE: {r['asset']}"
            else:
                sev = (r["severity"] or "?").upper()
                label = {"OUT_OF_SCOPE": "OUT-OF-SCOPE",
                         "NOT_IN_SCOPE": "NOT-IN-SCOPE",
                         "INVALID": "INVALID"}[r["verdict"]]
                line = f"{label} ({sev}): {r['asset']}"
            if show_rule and r["matched_rule"]:
                line += f" [rule: {r['matched_rule']}]"
            print(line)
            if show_rule:
                print(f"  reason: {r['reason']}")
        print(f"Summary: {len(results)} checked, {in_count} in-scope, "
              f"{len(findings)} findings -> exit {exit_code}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
