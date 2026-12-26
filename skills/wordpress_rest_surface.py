"""[SAFETY: read-only] wordpress-rest-surface: passive WordPress REST surface
(/wp-json, ?rest_route=), 0 requests, from evidence.

Opt-in --verify flag (+1 GET to the REST root; the URL from the evidence when
present, fallback an explicit --rest-url):
  - 200 + JSON with "routes" (dict) + "namespaces" containing "wp/v2" =
    **L3**: the real WordPress REST API index is read in full (a signature
    exclusive to WP; the host = the target itself, attribution is inherent).
    Sanitised evidence: route count + the namespace list only (the route
    path list is NOT kept: zero-retention);
  - 200 JSON without the WP shape / 200 HTML = not reproduced -> stays
    L1 + a note;
  - 401/403 = the endpoint is protected at the edge -> stays L1 + a note
    (the lead from the evidence stays valid);
  - network failure = stays L1 (fail-closed).
"""
from __future__ import annotations
import argparse, json, sys, re, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_page
from findings import make_finding, write_findings
from ua import user_agent  # noqa: E402

UA = user_agent()

PAT = re.compile(r"""wp-json|\?rest_route=""", re.I | re.S)
# Absolute wp-json URL from the evidence (link/og:shortlink etc.)
_WPJSON_URL = re.compile(r"https?://[^\s'\"<>]+/wp-json/?", re.I)


def wpjson_url_from_evidence(html: str) -> str | None:
    if not html:
        return None
    m = _WPJSON_URL.search(html)
    return m.group(0) if m else None


def strict_wpjson(body: str) -> dict | None:
    """The exclusive WP REST index signature: a "routes" dict (keys start
    with "/") + a "namespaces" list. wp/v2 is NOT required: a security plugin
    can filter that namespace while the index is still real (a real
    case: wp/v2 filtered, oembed/jetpack shown). Returns a sanitised
    summary or None."""
    try:
        doc = json.loads(body)
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    routes = doc.get("routes")
    ns = doc.get("namespaces")
    if not isinstance(routes, dict) or not isinstance(ns, list):
        return None
    if not routes or not ns:
        return None
    if not all(str(k).startswith("/") for k in list(routes)[:5]):
        return None  # route keys are always path prefixes (the WP shape)
    return {"n_routes": len(routes),
            "namespaces": [str(x) for x in ns][:12],
            "wp_v2_open": "wp/v2" in ns}


def _fetch(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            # a WP index with many plugins can be >256 KB (a real case:
            # jetpack/rttpg widen the routes): a 1 MB read cap
            # (bounded); larger = truncated JSON = fail-closed
            return {"status": r.status,
                    "body": r.read(1_000_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(32_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": e.code, "body": body}
    except Exception as exc:
        return {"status": None, "body": "",
                "error": type(exc).__name__}


def audit(url, html):
    rows = []
    m = PAT.findall(html) if html else []
    rest_url = wpjson_url_from_evidence(html or "")
    if m:
        sample = str(m[:3])[:300]
        desc = (f"WordPress REST surface (/wp-json, ?rest_route=) "
                f"passive, 0 request: {sample} (lead, 0 request).")
        if rest_url:
            desc += (f" REST root URL read from the evidence ({rest_url}): "
                     "the --verify path is available to reach L3.")
        rows.append(make_finding(tool="wordpress-rest-surface", title=f"WordPress REST surface found on {url}", severity="low", description=desc, recommendation="Review the configuration.", cwe=None, target_url=url, response=sample, evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","rest_url": rest_url}))
    else:
        rows.append(make_finding(tool="wordpress-rest-surface", title=f"No WordPress REST surface on {url}", severity="info", description=f"No passive WordPress REST surface (/wp-json, ?rest_route=) in the HTML evidence: CLEAR observation (0 request).", target_url=url, response=f"len={len(html) if html else 0}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only"}))
    return rows, {"url":url, "requests":0, "matched":bool(m),
                  "rest_url": rest_url}


def apply_verify(rows, meta, verify_url: str, res: dict):
    """Raise the L1 lead -> L3 when a re-GET reads the real WP REST index
    (exclusive signature). Failure/protected = stays L1 + a note."""
    lead = next((r for r in rows if r.get("verdict") == 1), None)
    meta["verify"] = {"url": verify_url, "status": res.get("status"),
                      "outcome": None}
    if lead is None:
        meta["verify"]["outcome"] = "no-lead"
        return rows, meta
    if res.get("status") is None:
        meta["verify"]["outcome"] = "error"
        lead["description"] = (str(lead["description"])
                               + f" Verification failed at the network level "
                                 f"({res.get('error')}): stays a lead "
                                 "(fail-closed).")
        return rows, meta
    info = strict_wpjson(res.get("body", "") or "")
    if res.get("status") == 200 and info:
        wp_v2 = info.get("wp_v2_open")
        meta["verify"].update({"outcome": "wp-rest-index",
                               "n_routes": info["n_routes"],
                               "namespaces": info["namespaces"],
                               "wp_v2_open": wp_v2})
        lead["verdict"] = 3
        from findings import verdict_tag as _vt
        lead["verdict_tag"] = _vt(3)
        lead["reportable"] = True  # contract: L3 => reportable
        lead["request"] = f"GET {verify_url} (REST root verification)"
        lead["response"] = json.dumps(
            {"status": 200, "n_routes": info["n_routes"],
             "namespaces": info["namespaces"],
             "wp_v2_open": info.get("wp_v2_open")},
            separators=(",", ":"))[:300]
        lead["evidence_kind"] = "request-response"
        lead["finding_class"] = "weakness"
        wp_v2_note = (
            "the wp/v2 namespace is REGISTERED: check user enumeration (wp/v2/"
            "users) for guests, see wp-posture."
            if wp_v2 else
            "the wp/v2 namespace is NOT registered (filtered by a security plugin/"
            "configuration): user enumeration via REST is likely blocked "
            "on this side (posture, not a guarantee).")
        lead["description"] = (
            "The WordPress REST API index is READ in full via a re-GET "
            f"({info['n_routes']} route, namespaces: "
            f"{', '.join(info['namespaces'])}): a signature exclusive to WP, "
            f"deterministic. {wp_v2_note} The route path list is NOT "
            "kept in the evidence (zero-retention).")
        lead["extra"] = {**(lead.get("extra") or {}), "verify": True}
        return rows, meta
    if res.get("status") in (401, 403):
        meta["verify"]["outcome"] = "protected"
        lead["description"] = (str(lead["description"])
                               + f" re-GET -> {res.get('status')} "
                                 "(the REST root is protected at the edge "
                                 "layer: the reference in the evidence stays a "
                                 "lead, verify manually).")
        return rows, meta
    meta["verify"]["outcome"] = "not-reproduced"
    lead["description"] = (str(lead["description"])
                           + f" re-GET -> HTTP {res.get('status')}, "
                             "not a WP REST index: not reproduced; "
                             "verify manually (fail-closed).")
    return rows, meta


def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] wordpress-rest-surface")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path HTML evidence (0 request)")
    ap.add_argument("--out", default="wordpress_rest_surface_findings.json")
    ap.add_argument("--verify", action="store_true",
                    help="opt-in: 1 GET to the REST root for L3 evidence")
    ap.add_argument("--rest-url", default=None,
                    help="explicit REST root URL (default: from the evidence)")
    args=ap.parse_args()
    html=read_page("wordpress-rest-surface", args.from_raw)
    if html is None:
        return 2
    rows,meta=audit(args.url, html)
    if args.verify:
        raw = args.rest_url or meta.get("rest_url")
        if raw and any(r.get("verdict") == 1 for r in rows):
            rows, meta = apply_verify(rows, meta, raw, _fetch(raw))
        else:
            # no lead / no URL: ZERO requests (bounded)
            meta["verify"] = {"url": raw, "outcome": "no-lead",
                              "status": None, "requests": 0}
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear = sum(1 for r in rows if r.get("category") in ("CLEAR", "AMAN"))
    vinfo = meta.get("verify") or {}
    print(f"wordpress-rest-surface: {len(rows)} findings ({clear} CLEAR) "
          f"(0 request{' +1 verify: ' + str(vinfo.get('outcome')) if vinfo else ''}) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
