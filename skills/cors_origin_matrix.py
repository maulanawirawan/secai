"""[SAFETY: bounded-requests] cors-origin-matrix — which origins does ONE
endpoint accept for cross-origin reads? (CWE-942) At most 18 harmless GET
requests that differ only in the Origin header.

Niche vs existing code: cors_checker sends one foreign origin and one suffix;
cors_poc_gen writes the page for a proven case. This skill finds the hole in
the comparison itself: a missing anchor, an unescaped dot, `null`, plain
http, a port, special characters browsers allow in host names.

When a completely foreign origin is accepted, that is the finding and the
other variants are not sent. Otherwise every accepted spelling is listed.

Levels: accepted twice together with Allow-Credentials = reproduced (L2). To
make it a proof, show that a logged-in victim's private data is readable;
that needs an own account and a browser. Without credentials it is a low
lead. `Access-Control-Allow-Origin: *` is not reported, because browsers
never send credentials with it.

--as-host names the web origin the rules are written for when the API lives
on another host. An unreachable host is unknown, never clean.

Exit: 0 report written; 2 input error.
"""
from __future__ import annotations

import argparse
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from http_probe import BudgetExceeded, Probe  # noqa: E402
from ua import user_agent  # noqa: E402

TOOL = "cors-origin-matrix"
SCHEMA = "secai.cors-origin-matrix/1"
BUDGET = 18
FOREIGN = "secai-cors.example"
SEVERE = {"any", "null", "prefix", "suffix", "dot-as-wildcard", "underscore", "backtick", "percent"}


def variants(scheme: str, host: str) -> list[tuple[str, str]]:
    """(name, Origin value) for a host; most dangerous first."""
    out = [("null", "null"), ("prefix", f"{scheme}://{host}.{FOREIGN}"), ("suffix", f"{scheme}://secai{host}")]
    if "." in host:
        out.append(("dot-as-wildcard", f"{scheme}://{host.replace('.', 'x', 1)}"))
    out += [("underscore", f"{scheme}://{host}_.{FOREIGN}"), ("backtick", f"{scheme}://{host}`.{FOREIGN}"),
            ("percent", f"{scheme}://{host}%60.{FOREIGN}"), ("subdomain", f"{scheme}://secai-cors.{host}"),
            ("port", f"{scheme}://{host}:8443"), ("trailing-dot", f"{scheme}://{host}."), ("case", f"{scheme}://{host.upper()}")]
    if scheme == "https":
        out.append(("http", f"http://{host}"))
    return out


def accepts(r: dict, origin: str) -> "tuple[bool, bool]":
    h = r["headers"]
    return h.get("access-control-allow-origin", "") == origin, h.get("access-control-allow-credentials", "").lower() == "true"


def audit(url: str, obs: dict) -> tuple[list[dict], dict]:
    """Pure: {reached, hits: [{name, origin, creds, request, response}]} -> (rows, meta)."""
    hits = obs["hits"]
    meta = {"url": url, "schema": SCHEMA, "accepted": [h["name"] for h in hits], "tried": obs["tried"]}
    common = {"tool": TOOL, "target_url": url, "status": "confirmed", "evidence_kind": "request-response"}
    strong = [h for h in hits if h["name"] in SEVERE]
    weak = [h for h in hits if h["name"] not in SEVERE]
    rows = []
    for group, dangerous in ((strong, True), (weak, False)):
        if not group:
            continue
        creds = [h for h in group if h["creds"]]
        h = (creds or group)[0]
        names = ", ".join(f"{x['name']} ({x['origin']})" for x in group)
        what = {"any": "every origin"}.get(h["name"], "origins an outsider can register" if dangerous else
                                           "origins next to your own, which matter when one of them is taken over or attacked on the network")
        rows.append(make_finding(
            **common, title=f"CORS accepts {what} on {url}", cwe="CWE-942",
            severity=("high" if dangerous else "medium") if creds else "low",
            description=f"Accepted and repeated: {names}. " + ("Credentials are allowed, so a page on that origin can read the answer as "
                                                              "the logged-in user. Confirm that the answer holds private data."
                                                              if creds else "Credentials are not allowed, so only public answers are readable."),
            recommendation="Compare the whole origin, scheme and port included, with a fixed list of strings. Never accept null.",
            request=h["request"], response=h["response"], verdict=2 if creds and dangerous else 1, confidence=0.9,
            extra={"category": "LEAD", "safety_class": "bounded-requests", "origins": [x["name"] for x in group]}))
    if not rows:
        why = (f"None of {obs['tried']} foreign or look-alike origins was accepted." if obs["reached"] else
               "The host did not answer. This is unknown, not clean.")
        common["status"] = "confirmed" if obs["reached"] else "unconfirmed"
        rows.append(make_finding(**common, title=f"No CORS weakness seen on {url}", severity="info", description=why,
                                 finding_class="posture", verdict=0, confidence=1.0,
                                 extra={"category": "CLEAR" if obs["reached"] else "MISC",
                                        "safety_class": "bounded-requests"}))
    return rows, meta


def observe(url: str, origin: str, probe: Probe) -> dict:
    p = urllib.parse.urlsplit(origin)
    obs = {"reached": False, "hits": [], "tried": 0}

    def attempt(name: str, value: str) -> bool:
        obs["tried"] += 1
        r = probe.send(url, headers={"Origin": value})
        if r["status"] is None:
            return False
        obs["reached"] = True
        ok, creds = accepts(r, value)
        if ok and accepts(probe.send(url, headers={"Origin": value}), value)[0]:
            obs["hits"].append({"name": name, "origin": value, "creds": creds, "request": r["request"],
                                "response": f"HTTP {r['status']}\nAccess-Control-Allow-Origin: {value}\n"
                                            f"Access-Control-Allow-Credentials: {str(creds).lower()}"})
            return True
        return False
    try:
        if attempt("any", f"https://{FOREIGN}") or not obs["reached"]:
            return obs
        for name, value in variants(p.scheme, p.hostname or ""):
            attempt(name, value)
    except BudgetExceeded:
        pass
    return obs


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description="[SAFETY: bounded-requests] cors-origin-matrix: look-alike origins against one "
                                             "endpoint, at most 18 GET requests.")
    ap.add_argument("--url", required=True, help="endpoint, best one that returns data of the logged-in user")
    ap.add_argument("--as-host", help="web origin the rules are written for, e.g. https://app.example (default: origin of --url)")
    ap.add_argument("--out", default="cors_origin_matrix.json")
    args = ap.parse_args(argv)
    url = args.url if "://" in args.url else "https://" + args.url
    origin = args.as_host or url
    for u in (url, origin):
        p = urllib.parse.urlsplit(u)
        if p.scheme not in ("http", "https") or not p.hostname:
            print(f"[{TOOL}] input error: not an http(s) URL: {u}", file=sys.stderr)
            return 2
    probe = Probe(BUDGET, user_agent=user_agent())
    rows, meta = audit(url, observe(url, origin, probe))
    meta.update({"requests": probe.sent, "safety_class": "bounded-requests"})
    write_findings(args.out, rows, meta)
    print(f"{TOOL}: accepted={meta['accepted']} ({probe.sent} requests) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
