"""[SAFETY: read-only] JS/asset endpoint extractor working from stored evidence.

Extracts the application surface from HTML that is ALREADY stored (zero
requests): script src, API-like endpoints in inline scripts, form actions.
The result is a surface inventory (L0/L1 lead), not a vulnerability claim.

Usage:
  python skills/js_endpoints.py --url https://host/ \
      --from-raw evidence.html --out f.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urljoin

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

RE_SCRIPT = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
RE_API = re.compile(
    r"""["'`](/(?:api|v\d|rest|graphql|ajax|json)/[A-Za-z0-9_\-/.]{1,80})["'`]""",
    re.I)
RE_FORM = re.compile(r"""<form[^>]+action=["']([^"']+)["']""", re.I)
RE_SECRETISH = re.compile(
    r"""["']((?:sk|pk|key|token|secret|Bearer)[_\-][A-Za-z0-9_\-]{8,})["']""",
    re.I)


def extract(url: str, html: str) -> dict:
    scripts = sorted({urljoin(url, s) for s in RE_SCRIPT.findall(html)})
    apis = sorted({m for m in RE_API.findall(html)})
    forms = sorted({urljoin(url, a) for a in RE_FORM.findall(html)})
    secrets = sorted({m for m in RE_SECRETISH.findall(html)})
    return {"scripts": scripts, "api_paths": apis, "form_actions": forms,
            "secret_like": secrets}


def audit(url: str, html: str) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    data = extract(url, html)

    rows.append(make_finding(
        tool="js-endpoints",
        title=f"App surface on {url}: {len(data['scripts'])} scripts, "
              f"{len(data['api_paths'])} api paths, "
              f"{len(data['form_actions'])} forms",
        severity="info",
        description="Application surface inventory from stored HTML, "
                    "zero requests. The endpoint list is used to plan "
                    "authorised testing.",
        target_url=url, response=json.dumps(data)[:400],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=0,
        extra={"category": "SURFACE", "safety_class": "read-only",
               **data}))

    for s in data["secret_like"]:
        rows.append(make_finding(
            tool="js-endpoints",
            title=f"Secret-like string in page source on {url}: {s[:24]}...",
            severity="medium",
            description="Credential-shaped string written in a public page's "
                        "source: authorised manual verification is "
                        "needed (it may be a dummy). LEAD, not a claim.",
            rec="Move the credential to the server; do not inline it in HTML.",
            cwe="CWE-798", target_url=url,
            response=f"pattern: {s[:40]}",
            evidence_kind="request-response", finding_class="weakness",
            confidence=0.7, status="unconfirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class": "read-only"}))

    return rows, {"url": url, "requests": 0, **{k: len(v) for k, v in
                                                data.items()}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True,
                    help="stored HTML (zero requests)")
    ap.add_argument("--out", default="js_findings.json")
    args = ap.parse_args()
    if not Path(args.from_raw).is_file():
        print("js-endpoints: --from-raw evidence missing: %s -> no claim "
              "(fail-closed)" % args.from_raw, file=sys.stderr)
        return 2
    html = Path(args.from_raw).read_text(encoding="utf-8", errors="replace")
    rows, meta = audit(args.url, html)
    write_findings(args.out, rows, {**meta, "safety_class": "read-only"})
    print(f"js-endpoints: {len(rows)} findings (0 request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
