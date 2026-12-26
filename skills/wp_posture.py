"""[SAFETY: bounded-requests] wp-posture: WordPress installation posture
from the target URL (F60; prompted by a real dayanastudios verification:
user enumeration + version + xmlrpc + login = a brute-force surface).

Bounded to MAX 6 GETs: / (version generator), /wp-json/wp/v2/users
(enumeration), /wp-login.php, /xmlrpc.php, /wp-config.php.bak,
/debug.log. All read-only GETs: NO password brute force, NO
payloads. What is locked in:
  - confirmed user enumeration (200 + a slug list, guest without
    credentials) = L3 reportable (deterministic, CWE-200);
  - a live xmlrpc.php (200/405 on GET) = L1 (CWE-XXX: CWE-693? ->
    no specific CWE, inventory);
  - an open wp-login.php = L1 inventory;
  - an explicit version in the meta generator = L1 + a fact for cve-matcher;
  - a readable /debug.log / wp-config backup = L2 (sensitive file
    exposed, CWE-538/540);
  - not WordPress (no marker) = CLEAR.
"""
from __future__ import annotations

import json

import argparse
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import not_assessed  # noqa: E402
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 6
TIMEOUT_S = 10.0
_RE_WP = re.compile(r"wp-content|wp-includes|wp-json", re.I)
_RE_GENERATOR = re.compile(
    r"<meta[^>]+generator[^>]+content=[\"']([^\"']+)[\"']", re.I)
_RE_SLUG = re.compile(r"\"slug\"\s*:\s*\"([A-Za-z0-9_.\\-]+)\"")
_SENSITIVE_PATHS = ("/debug.log", "/wp-config.php.bak", "/wp-config.php~")


def _get(base: str, path: str):
    """One bounded GET (module-level helper, batch 6 guard lesson:
    a helper inside audit() triggers the return-shape guard)."""
    try:
        req = urllib.request.Request(
            base + path, method="GET",
            headers={"User-Agent": "secai-wp-posture"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return r.status, r.read(64_000).decode(
                "utf-8", "replace"), dict(r.headers.items())
    except urllib.error.HTTPError as e:
        return (e.code,
                (e.read(16_000) or b"").decode("utf-8", "replace"),
                dict(e.headers.items()) if e.headers else {})
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"[:120], {}

def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): max 6 GETs -> (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base

    rows: list[dict] = []
    n_get = 0
    # 1) homepage: WP marker + generator version
    st, body, _ = _get(base, "/")
    n_get += 1
    is_wp = bool(_RE_WP.search(body)) if st == 200 else False
    gm = _RE_GENERATOR.search(body) if st == 200 else None
    gen = gm.group(1) if gm else None
    if st is None:
        rows.append(not_assessed(
            "wp-posture", f"Network failure on {base}: no CLEAR claim", base,
            f"The homepage did not answer ({body}); that is no evidence of no "
            "WordPress (fail-closed).", "bounded-requests"))
        return rows, {"url": base, "requests": n_get, "is_wp": False,
                      "users": [], "exposures": 0}
    if not is_wp:
        rows.append(make_finding(
            tool="wp-posture",
            title=f"No WordPress marker on {base}",
            severity="info",
            description="The homepage has no WordPress marker "
                        "(wp-content/wp-includes/wp-json): the WP skill "
                        "stops here (CLEAR/scope).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))
        return rows, {"url": base, "requests": n_get, "is_wp": False,
                      "users": [], "exposures": 0}
    versions = re.findall(r"[Ww]ordPress\s+(\d+\.\d+(?:\.\d+)?)", gen or "")
    if versions:
        rows.append(make_finding(
            tool="wp-posture",
            title=f"WordPress version exposed in the meta generator "
                  f"({versions[0]})",
            severity="low",
            description=f"The meta generator states the exact version "
                        f"({gen[:120]}): a map for matching public core/plugin "
                        "CVEs. The version fact is passed to "
                        "cve-matcher.",
            recommendation="Remove/hide the version meta generator "
                           "(theme/security plugin).",
            cwe="CWE-200", target_url=base + "/",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "WP-POSTURE", "safety_class":
                   "bounded-requests", "version": versions[0]}))
    # 2) user enumeration via REST (guest)
    st_u, body_u, _ = _get(base, "/wp-json/wp/v2/users")
    n_get += 1
    users: list[str] = []
    if st_u == 200:
        try:
            arr = json.loads(body_u)
            if isinstance(arr, list):
                users = [u.get("slug") for u in arr
                         if isinstance(u, dict) and u.get("slug")]
        except Exception:  # noqa: BLE001
            pass
    if users:
        rows.append(make_finding(
            tool="wp-posture",
            title=f"WordPress user enumeration via the REST API "
                  f"({', '.join(users[:5])})",
            severity="medium",
            description=f"GET /wp-json/wp/v2/users returns 200 "
                        f"with public user slugs ({', '.join(users[:5])}"
                        f"{'; +' + str(len(users) - 5) + ' more' if len(users) > 5 else ''}) "
                        "without credentials: a ready-made brute-force/"
                        "password-spray target list (combined with "
                        "wp-login/xmlrpc when live). Deterministic and "
                        "reproducible.",
            recommendation="Block the users endpoint for guests (filter "
                           "rest_endpoints / a security plugin), align "
                           "the admin nickname, limit login attempts, 2FA.",
            cwe="CWE-200", target_url=base + "/wp-json/wp/v2/users",
            request="GET /wp-json/wp/v2/users -> 200 (guest)",
            response="slug: " + ", ".join(users[:10]),
            evidence_kind="request-response", finding_class="weakness",
            confidence=1.0, status="confirmed", verdict=3,
            extra={"category": "WP-POSTURE", "safety_class":
                   "bounded-requests", "users": users[:10]}))
    # 3) xmlrpc alive
    st_x, _, _ = _get(base, "/xmlrpc.php")
    n_get += 1
    if st_x in (200, 405):
        rows.append(make_finding(
            tool="wp-posture",
            title=f"WordPress XML-RPC active on {base}",
            severity="low",
            description=f"GET /xmlrpc.php -> {st_x} (live endpoint): "
                        "system.listMethods/multicall enable "
                        "amplified brute force when unused.",
            recommendation="Turn off XML-RPC when it is not used "
                           "(filter xmlrpc_enabled / block the path).",
            cwe=None, target_url=base + "/xmlrpc.php",
            request=f"GET /xmlrpc.php -> {st_x}",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "WP-POSTURE", "safety_class":
                   "bounded-requests", "status": st_x}))
    # 4) wp-login open
    st_l, body_l, _ = _get(base, "/wp-login.php")
    n_get += 1
    if st_l == 200 and ("user_login" in body_l
                        or "wp-login" in body_l.lower()):
        rows.append(make_finding(
            tool="wp-posture",
            title=f"WordPress login page open on {base}",
            severity="info",
            description="wp-login.php renders a public login form: "
                        "inventory (WP standard); combined with "
                        "user enumeration = a target list.",
            recommendation="Limit login attempts + 2FA; restrict "
                           "wp-login access where possible.",
            cwe=None, target_url=base + "/wp-login.php",
            request=f"GET /wp-login.php -> {st_l}",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "WP-POSTURE", "safety_class":
                   "bounded-requests"}))
    silent = [p for p, code in (("/wp-json/wp/v2/users", st_u),
                                ("/xmlrpc.php", st_x),
                                ("/wp-login.php", st_l)) if code is None]
    # 5-6) sensitive files
    for pth in _SENSITIVE_PATHS:
        if n_get >= MAX_GETS:
            break
        st_s, body_s, _ = _get(base, pth)
        n_get += 1
        if st_s is None:
            silent.append(pth)
        if st_s == 200 and (
                ("wp-config" in pth and body_s.strip())
                or ("debug.log" in pth and len(body_s.strip()) > 20)):
            rows.append(make_finding(
                tool="wp-posture",
                title=f"Sensitive file exposed: {pth}",
                severity="high" if "wp-config" in pth else "medium",
                description=f"GET {pth} -> 200 with content "
                            f"({len(body_s)} bytes): backup/log files "
                            "must not be reachable from the web.",
                recommendation="Remove the file from the webroot + block access "
                               "(a deny rule), rotate credentials if "
                               "wp-config holds DB credentials.",
                cwe="CWE-538" if "debug" in pth else "CWE-540",
                target_url=base + pth,
                request=f"GET {pth} -> {st_s}",
                response=body_s[:150],
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=2,
                extra={"category": "WP-POSTURE", "safety_class":
                       "bounded-requests"}))
    if not any(r.get("category") == "WP-POSTURE" for r in rows) and silent:
        rows.append(not_assessed(
            "wp-posture", f"WordPress posture not complete on {base}", base,
            f"WordPress detected, but {len(silent)} of {n_get} requests got "
            f"no answer: {', '.join(silent)}.", "bounded-requests"))
    elif not any(r.get("category") == "WP-POSTURE" for r in rows):
        rows.append(make_finding(
            tool="wp-posture",
            title=f"Clean WordPress posture on {base}",
            severity="info",
            description=f"WordPress detected, but with no user "
                        "enumeration, no exposed version, xmlrpc closed, "
                        "and no sensitive files (CLEAR/inventory, "
                        f"{n_get} GET).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))
    exposures = sum(1 for r in rows if r.get("category") == "WP-POSTURE"
                    and r.get("verdict", 0) >= 1)
    meta = {"url": base, "requests": n_get, "is_wp": True,
            "users": users, "version": versions[0] if versions else None,
            "exposures": exposures}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="wp_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"wp-posture: wp={meta['is_wp']} users={len(meta['users'])} "
          f"exposures={meta['exposures']} ({meta['requests']} GET) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
