"""[SAFETY: read-only] wsdl_surface_audit — OFFLINE look at the surface a
WSDL or WADL document describes. NO network.

Niche vs existing code: openapi_spec_audit reads OpenAPI documents. Older
SOAP and XML services publish WSDL or WADL instead.

Input: --document FILE (repeatable), WSDL 1.1, WSDL 2.0 or WADL.

Checks: endpoint-without-tls (high), sensitive-operation (medium; the name or
method changes data, users or files: test it without a login on an authorised
system), no-security-policy (low; the document asks for no message or
transport security, which may be enforced elsewhere).
All operations are listed in `stats`.

A document with a DTD is refused.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, read_text, run  # noqa: E402

SCHEMA = "secai.wsdl-surface-audit/1"
SENSITIVE = re.compile(r"^(delete|remove|drop|create|add|update|set|reset|change|upload|import|exec|run|admin|grant|assign|transfer|pay|disable|enable)"
                       r"(?=[A-Z_]|$)|password|admin|credential|sql|command|config", re.I)


def _n(el) -> str:
    return el.tag.rsplit("}", 1)[-1]


def audit(text: str, name: str) -> tuple[list[dict], list[str]]:
    if "<!DOCTYPE" in text:
        raise InputError(f"{name}: a document with a DTD is refused")
    try:
        root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", text))
    except ET.ParseError as exc:
        raise InputError(f"{name}: invalid XML: {exc}") from exc
    kind = _n(root)
    ops, urls = [], []
    if kind in ("definitions", "description"):
        for p in root.iter():
            if _n(p) in ("portType", "interface"):
                ops += [o.get("name", "") for o in p if _n(o) == "operation"]
            if _n(p) in ("address", "endpoint") and (p.get("location") or p.get("address")):
                urls.append(p.get("location") or p.get("address"))
        risky = [o for o in ops if SENSITIVE.search(o)]
    elif kind == "application":
        def walk(el, base):
            for c in el:
                if _n(c) == "resources":
                    urls.append(c.get("base", ""))
                    walk(c, "")
                elif _n(c) == "resource":
                    walk(c, f"{base}/{c.get('path', '').strip('/')}")
                elif _n(c) == "method" and c.get("name"):
                    ops.append(f"{c.get('name')} {base or '/'}")
        walk(root, "")
        risky = [o for o in ops if o.split()[0] in ("DELETE", "PUT", "PATCH")]
    else:
        raise InputError(f"{name}: root element is {kind}, a WSDL or WADL document is expected")
    if not ops:
        raise InputError(f"{name}: no operations found")
    out = [finding("endpoint-without-tls", "high", f"{name}: {u}", file=name) for u in sorted(set(urls)) if u.lower().startswith("http://")]
    for o in dict.fromkeys(risky):
        out.append(finding("sensitive-operation", "medium", f"{name}: {o}", file=name))
    if kind != "application" and not any(_n(e) in ("Policy", "PolicyReference") for e in root.iter()):
        out.append(finding("no-security-policy", "low", f"{name}: no WS-Policy element", file=name))
    return out, list(dict.fromkeys(ops))


def collect(args):
    out, ops = [], []
    for p in args.document:
        f, o = audit(read_text(p), Path(p).name)
        out += f
        ops += o
    return out, {"documents": len(args.document), "operations": ops}, []


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--document", action="append", required=True, help="WSDL or WADL file (repeatable)")
    return run(argv, doc="Offline surface audit of WSDL and WADL documents.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
