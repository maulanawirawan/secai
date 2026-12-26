"""[SAFETY: bounded-requests] php-posture: PHP runtime posture from the
target URL (F66a; Black October 2026 background: php2shell, unauthenticated
RCE CVE-2026-109618/109619; the operator multi-branch KB already existed,
but no skill collected PHP markers + versions specifically).

Bounded to MAX 4 GETs, read-only, no payloads and no brute force:
  1. /                        -> X-Powered-By / Server / Set-Cookie,
                                 a PHPSESSID marker + PHP error traces;
  2. /?=PHPE9568F34-...       -> the expose_php easter egg (strict
                                 signature: content-type image/gif AND a body
                                 starting with GIF89a);
  3. /phpinfo.php             -> the "phpinfo()" + "PHP Version"
                                 + ("php.ini" | "System") signature = L2 (CWE-538);
  4. /info.php                -> a second candidate path, same signature.

Zero-FP: the easter egg only counts when the content-type is image/gif AND the
body starts with GIF89a (an HTML 200 page does not count); phpinfo needs all
three signatures. An explicit X.Y.Z version is recorded as a cve-matcher fact
(php2shell KB range 4.0.0..8.5.12). No marker = CLEAR.
Every probe failing at the network level = NO CLEAR claim (fail-closed).
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 4
TIMEOUT_S = 10.0
EASTER_EGG = "/?=PHPE9568F34-D428-11d2-A769-00AA001ACF42"
INFO_PATHS = ("/phpinfo.php", "/info.php")
_RE_PHP_VER = re.compile(r"PHP/(\d+\.\d+(?:\.\d+)?)", re.I)
_RE_PHP_ERR = re.compile(r"PHP (?:Warning|Notice|Fatal error|Parse error)")
_CVE_NOTE = ("Black October 2026: php2shell CVE-2026-109618/109619 "
             "(unauthenticated RCE, CVSS 9.2); the operator KB holds "
             "the range 4.0.0..8.5.12: explicit versions go to "
             "cve-matcher, manual verification is still required.")


def _get(base: str, path: str):
    """One bounded GET (module-level helper: return-shape guard)."""
    try:
        req = urllib.request.Request(
            base + path, method="GET",
            headers={"User-Agent": "secai-php-posture"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return (r.status, r.read(64_000).decode("utf-8", "replace"),
                    dict(r.headers.items()))
    except urllib.error.HTTPError as e:
        return (e.code,
                (e.read(16_000) or b"").decode("utf-8", "replace"),
                dict(e.headers.items()) if e.headers else {})
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"[:120], {}


def _hget(headers: dict, name: str) -> str:
    lname = name.lower()
    for k, v in headers.items():
        if str(k).lower() == lname:
            return str(v)
    return ""


def _phpinfo_sig(body: str) -> bool:
    """All three signatures together: generic login/error pages are rejected."""
    low = body.lower()
    return ("phpinfo()" in low and "php version" in low
            and ("php.ini" in low or "system" in low))


def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): max 4 GETs -> (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base

    rows: list[dict] = []
    n_get = 0
    responded = 0

    # 1) homepage: header/cookie/body marker
    st, body, hdrs = _get(base, "/")
    n_get += 1
    responded += 1 if st is not None else 0
    blob = body + " " + " ".join(f"{k}: {v}" for k, v in hdrs.items())
    powered = _hget(hdrs, "x-powered-by")
    server = _hget(hdrs, "server")
    cookie = _hget(hdrs, "set-cookie")
    version = None
    for cand in (powered, server, body):
        m = _RE_PHP_VER.search(cand or "")
        if m:
            version = m.group(1)
            break
    is_php = ("php" in powered.lower()
              or "phpsessid" in cookie.lower()
              or bool(_RE_PHP_ERR.search(blob)))

    # 2) easter-egg expose_php (signature: image/gif + GIF89a)
    expose_php = False
    st_e, body_e, hdrs_e = _get(base, EASTER_EGG)
    n_get += 1
    responded += 1 if st_e is not None else 0
    ctype = _hget(hdrs_e, "content-type").lower()
    if (st_e == 200 and "image/gif" in ctype
            and body_e.startswith("GIF89a")):
        expose_php = True
        is_php = True

    # 3-4) phpinfo exposure (all three signatures together)
    phpinfo_paths: list[str] = []
    for pth in INFO_PATHS:
        if n_get >= MAX_GETS:
            break
        st_i, body_i, _ = _get(base, pth)
        n_get += 1
        responded += 1 if st_i is not None else 0
        if st_i == 200 and _phpinfo_sig(body_i):
            phpinfo_paths.append(pth)
            is_php = True

    if is_php:
        if version:
            rows.append(make_finding(
                tool="php-posture",
                title=f"PHP version exposed on {base} ({version})",
                severity="low",
                description=f"A PHP/{version} marker is visible in the "
                            f"header/body target. {_CVE_NOTE}",
                recommendation="Set expose_php=Off (hide "
                               "X-Powered-By), patch to the php2shell fix "
                               "release, verify the version branch in the "
                               "cve-kb operator.",
                cwe="CWE-200", target_url=base + "/",
                request="GET / -> marker PHP",
                response=(f"X-Powered-By: {powered}"
                          if powered else f"PHP/{version}")[:150],
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=1,
                extra={"category": "SURFACE", "safety_class":
                       "bounded-requests", "version": version,
                       "tech": f"php {version}"}))
        else:
            rows.append(make_finding(
                tool="php-posture",
                title=f"PHP runtime detected on {base} "
                      f"(version not explicit)",
                severity="info",
                description="A PHP marker is visible (X-Powered-By/"
                            "PHPSESSID/error body) but the version is not "
                            "exposed: inventory; verify the version "
                            "manually if a php2shell check is needed.",
                target_url=base + "/",
                request="GET / -> PHP marker without a version",
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=0,
                extra={"category": "SURFACE", "safety_class":
                       "bounded-requests", "version": None,
                       "tech": "php"}))
        if expose_php:
            rows.append(make_finding(
                tool="php-posture",
                title=f"expose_php active: the PHP logo easter egg "
                      f"is served on {base}",
                severity="low",
                description="The expose_php easter-egg GET returns an "
                            "image/gif starting with GIF89a: expose_php=On; "
                            "this behaviour can narrow down the PHP version.",
                recommendation="Set expose_php=Off in php.ini.",
                cwe="CWE-200", target_url=base + EASTER_EGG,
                request=f"GET {EASTER_EGG} -> 200 image/gif GIF89a",
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=1,
                extra={"category": "SURFACE", "safety_class":
                       "bounded-requests"}))
        for pth in phpinfo_paths:
            rows.append(make_finding(
                tool="php-posture",
                title=f"phpinfo() exposed: {pth}",
                severity="high",
                description="An open phpinfo page (signature "
                            "phpinfo()+PHP Version+php.ini/System): "
                            "a configuration/path/env leak (CWE-538).",
                recommendation="Remove the phpinfo file from the webroot or "
                               "restrict access; rotate any secrets "
                               "shown.",
                cwe="CWE-538", target_url=base + pth,
                request=f"GET {pth} -> 200 signature phpinfo",
                response="signature phpinfo()/PHP Version/php.ini",
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=2,
                extra={"category": "SURFACE", "safety_class":
                       "bounded-requests"}))
    elif responded == 0:
        rows.append(make_finding(
            tool="php-posture",
            title=f"Network failure on {base}: no CLEAR claim",
            severity="info",
            description=f"All {n_get} GETs failed at the network level; a connection "
                        "failure is NOT evidence that there is no marker "
                        "(fail-closed).",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=0,
            extra={"category": "MISC", "safety_class":
                   "bounded-requests", "network_error": True}))
    else:
        rows.append(make_finding(
            tool="php-posture",
            title=f"None of the searched markers on {base} "
                  f"({n_get} GET)",
            severity="info",
            description="No PHP marker (X-Powered-By/PHPSESSID/"
                        "error body/easter-egg/phpinfo) with a "
                        "strict signature: CLEAR/inventory.",
            target_url=base,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class":
                   "bounded-requests"}))

    meta = {"url": base, "requests": n_get, "is_php": is_php,
            "version": version, "expose_php": expose_php,
            "phpinfo": phpinfo_paths}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="php_posture.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"php-posture: php={meta['is_php']} "
          f"version={meta['version']} phpinfo={len(meta['phpinfo'])} "
          f"({meta['requests']} GET) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
