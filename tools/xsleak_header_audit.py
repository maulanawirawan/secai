"""[SAFETY: read-only] xsleak_header_audit — OFFLINE check whether a stored
answer is isolated from other websites (cross-site leaks, XS-Leaks). NO
network.

Niche vs existing code: http_security_headers and
clickjacking_protection_checker look at single protections. This tool asks one
question about a private page: can a foreign site learn something about it
without reading it?

Input: --response FILE, a raw HTTP response (status line, headers, body) of a
page that differs between users; repeatable.

Checks, all low because each one needs a page whose size, status, frames or
speed depends on private data:
  window-reference-open   no Cross-Origin-Opener-Policy: a foreign page that
                          opened this one can count its frames
  resource-embeddable     no Cross-Origin-Resource-Policy: it can be loaded as
                          an image or script, and success or failure is visible
  frameable               neither frame-ancestors nor X-Frame-Options
  cache-probing-possible  without no-store, load time shows whether it was
                          visited
  cookie-sent-cross-site  SameSite=None: foreign requests arrive logged in

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, read_text, run  # noqa: E402

SCHEMA = "secai.xsleak-header-audit/1"


def audit(raw: str, name: str) -> list[dict]:
    head = re.sub(r"\r+\n", "\n", raw).partition("\n\n")[0].splitlines()
    if not head or not re.match(r"HTTP/[\d.]+ \d{3}", head[0]):
        raise InputError(f"{name}: not a raw HTTP response (HTTP/1.1 200 ... expected)")
    h: dict[str, list[str]] = {}
    for ln in head[1:]:
        k, sep, v = ln.partition(":")
        if sep:
            h.setdefault(k.strip().lower(), []).append(v.strip())

    def val(k: str) -> str:
        return ", ".join(h.get(k, [])).lower()
    out = []

    def add(check: str, msg: str):
        out.append(finding(check, "low", f"{name}: {msg}", file=name))
    if not re.search(r"same-origin|noopener-allow-popups", val("cross-origin-opener-policy")):
        add("window-reference-open", f"Cross-Origin-Opener-Policy is {val('cross-origin-opener-policy') or 'missing'}")
    if not val("cross-origin-resource-policy").startswith("same-"):
        add("resource-embeddable", f"Cross-Origin-Resource-Policy is {val('cross-origin-resource-policy') or 'missing'}")
    if "frame-ancestors" not in val("content-security-policy") and not re.search(r"deny|sameorigin", val("x-frame-options")):
        add("frameable", "no frame-ancestors and no X-Frame-Options")
    if "no-store" not in val("cache-control"):
        add("cache-probing-possible", f"Cache-Control is {val('cache-control') or 'missing'}")
    for c in h.get("set-cookie", []):
        if re.search(r";\s*samesite=none", c, re.I):
            add("cookie-sent-cross-site", f"cookie {c.partition('=')[0]} is SameSite=None")
    return out


def collect(args):
    out = [f for p in args.response for f in audit(read_text(p), Path(p).name)]
    return out, {"responses": len(args.response)}, ["headers only; whether the page leaks depends on what differs between users"]


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--response", action="append", required=True, help="raw HTTP response of a private page (repeatable)")
    return run(argv, doc="Offline check of cross-site isolation headers.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
