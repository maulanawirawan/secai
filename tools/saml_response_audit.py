"""[SAFETY: read-only] saml_response_audit — OFFLINE check of a captured
SAML 2.0 response for the defects behind single sign-on bypasses. NO network.

Niche vs existing code: skills/saml_metadata_audit reads published metadata
and certificate dates. This tool reads the actual login message.

Input: --response FILE, either the base64 value of the SAMLResponse
parameter (plain or deflated, URL-encoded or not) or the decoded XML.

Checks:
  unsigned-assertion     no signature covers the assertion
  signature-covers-other-element  a signature sits in one element but
                         references another (signature wrapping shape)
  multiple-assertions, duplicate-id, assertion-in-unexpected-place
                         other wrapping shapes
  comment-in-identifier  an XML comment splits a NameID or attribute value;
                         parsers disagree about the text
  dtd-present            a DTD; the document is then not parsed any further
  weak-signature-algorithm (SHA-1), hmac-signature, dangerous-transform
  audience-missing / audience-mismatch, recipient-missing /
  recipient-mismatch, unsolicited-response, long-validity, expired
  assertion-reused       the same assertion ID as in --previous FILE
  cbc-encryption         encrypted assertion in CBC mode

What this does NOT do: it does not verify the signature value, because that
needs the identity provider's certificate and exclusive canonicalisation.
A clean result says the message has none of the shapes above. Whether the
service provider rejects a modified message has to be tested on an
authorised target.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.

Usage:
  python tools/saml_response_audit.py --response saml.txt \\
      --audience https://sp.example/metadata --acs-url https://sp.example/acs
"""
from __future__ import annotations

import base64
import binascii
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, read_text, run  # noqa: E402

SCHEMA = "secai.saml-response-audit/1"
SAFE_TRANSFORMS = {"http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                   "http://www.w3.org/2001/10/xml-exc-c14n#", "http://www.w3.org/2006/12/xml-c14n11",
                   "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"}


def decode(text: str) -> str:
    """Raw XML, base64 or deflated base64 -> XML text."""
    s = text.strip()
    if s.startswith("<"):
        return s
    if "=" in s[:20] and s.split("=", 1)[0] == "SAMLResponse":
        s = s.split("=", 1)[1].split("&")[0]
    if "%" in s:
        s = urllib.parse.unquote(s)
    s = re.sub(r"\s+", "", s).replace("-", "+").replace("_", "/")
    try:
        data = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InputError("neither XML nor base64") from exc
    if not data.lstrip().startswith(b"<"):
        try:
            data = zlib.decompressobj(-15).decompress(data, 8 * 1024 * 1024)
        except zlib.error as exc:
            raise InputError("base64 content is not XML") from exc
    return data.decode("utf-8", "replace").strip()


def _n(el) -> str:
    return el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else "#comment"


def _all(root, name: str) -> list:
    return [e for e in root.iter() if _n(e) == name]


def _time(value: "str | None") -> "datetime | None":
    try:
        t = datetime.fromisoformat((value or "").replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse(xml: str):
    try:
        root = ET.fromstring(xml, ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))
    except ET.ParseError as exc:
        raise InputError(f"invalid XML: {exc}") from exc
    if _n(root) != "Response":
        raise InputError(f"root element is {_n(root)}, a SAML Response is expected")
    return root


def audit(xml: str, now: datetime, audience: "str | None" = None, acs: "str | None" = None,
          max_minutes: int = 60) -> tuple[list[dict], dict]:
    if re.search(r"<!(DOCTYPE|ENTITY)", xml, re.I):
        return [finding("dtd-present", "high", "the message contains a DTD; a SAML parser must refuse it "
                        "(entity expansion, external entities)")], {"assertions": None}
    root = parse(xml)
    parent = {c: p for p in root.iter() for c in p}
    out: list[dict] = []
    ids = Counter(e.get("ID") for e in root.iter() if e.get("ID"))
    for i in sorted(k for k, v in ids.items() if v > 1):
        out.append(finding("duplicate-id", "high", f"ID {i} is used {ids[i]} times; a signature reference to it "
                           "is ambiguous"))
    covered: set = set()
    for sig in _all(root, "Signature"):
        owner = parent.get(sig)
        refs = [r.get("URI", "") for r in _all(sig, "Reference") if parent.get(parent.get(r)) is sig]
        for uri in refs:
            if owner is not None and (uri == "#" + (owner.get("ID") or "\0") or (uri == "" and owner is root)):
                covered.add(owner)
            else:
                where = f"{_n(owner)} {owner.get('ID')}" if owner is not None else "the root"
                out.append(finding("signature-covers-other-element", "high",
                                   f"the signature inside {where} references {uri or 'the whole document'}, "
                                   "not its own parent"))
        for m in _all(sig, "SignatureMethod"):
            alg = m.get("Algorithm", "")
            if "hmac" in alg.lower():
                out.append(finding("hmac-signature", "high", f"signature uses a shared-key algorithm: {alg}"))
            elif alg.lower().endswith(("#rsa-sha1", "#dsa-sha1", "#rsa-md5")):
                out.append(finding("weak-signature-algorithm", "medium", f"signature algorithm {alg}"))
        for t in _all(sig, "Transform"):
            alg = t.get("Algorithm", "")
            if alg.removesuffix("#WithComments").rstrip("#") not in {x.rstrip("#") for x in SAFE_TRANSFORMS}:
                out.append(finding("dangerous-transform", "high", f"signature transform {alg or '(empty)'}; only "
                                   "enveloped-signature and canonicalisation are expected"))
    assertions = _all(root, "Assertion")
    encrypted = _all(root, "EncryptedAssertion")
    if len(assertions) + len(encrypted) > 1:
        out.append(finding("multiple-assertions", "high", f"{len(assertions) + len(encrypted)} assertions in one "
                           "response; the verified one and the used one can differ"))
    for a in assertions:
        aid = a.get("ID", "(no ID)")
        if parent.get(a) is not root:
            out.append(finding("assertion-in-unexpected-place", "high",
                               f"assertion {aid} sits inside {_n(parent[a])}, not directly in the response"))
        if a not in covered and not (root in covered and parent.get(a) is root):
            out.append(finding("unsigned-assertion", "critical", f"no signature covers assertion {aid}"))
        for el in a.iter():
            if _n(el) in ("NameID", "AttributeValue", "Issuer") and any(_n(c) == "#comment" for c in el):
                out.append(finding("comment-in-identifier", "high", f"an XML comment splits the {_n(el)} in "
                                   f"assertion {aid}; some parsers return only the text before it"))
        aud = [(e.text or "").strip() for e in _all(a, "Audience")]
        if not aud:
            out.append(finding("audience-missing", "high", f"assertion {aid} names no audience; it is valid for "
                               "every service that trusts this identity provider"))
        elif audience and audience not in aud:
            out.append(finding("audience-mismatch", "high", f"audience {', '.join(aud)} is not {audience}"))
        data = _all(a, "SubjectConfirmationData")
        rcpt = {d.get("Recipient") for d in data} - {None}
        if not rcpt:
            out.append(finding("recipient-missing", "medium", f"assertion {aid} names no recipient"))
        elif acs and acs not in rcpt:
            out.append(finding("recipient-mismatch", "high", f"recipient {', '.join(sorted(rcpt))} is not {acs}"))
        if not root.get("InResponseTo") and not any(d.get("InResponseTo") for d in data):
            out.append(finding("unsolicited-response", "low", "no InResponseTo: the login was not started by the "
                               "service, which allows login CSRF and easier replay"))
        ends = [t for t in (_time(e.get("NotOnOrAfter")) for e in [*data, *_all(a, "Conditions")]) if t]
        starts = [t for t in (_time(e.get("NotBefore")) for e in _all(a, "Conditions")) if t]
        start = min(starts) if starts else _time(a.get("IssueInstant")) or now
        if not ends:
            out.append(finding("long-validity", "medium", f"assertion {aid} never expires"))
        else:
            if max(ends) - start > timedelta(minutes=max_minutes):
                out.append(finding("long-validity", "medium", f"assertion {aid} is valid for {max(ends) - start}"))
            if max(ends) <= now:
                out.append(finding("expired", "info", f"assertion {aid} expired at {max(ends).isoformat()}; the "
                                   "service must refuse it now"))
    for e in encrypted:
        for m in _all(e, "EncryptionMethod"):
            if "cbc" in m.get("Algorithm", ""):
                out.append(finding("cbc-encryption", "low", f"encrypted with {m.get('Algorithm')}; CBC has no "
                                   "integrity check of its own"))
    if not assertions and not encrypted:
        raise InputError("the response contains no assertion (an error status?)")
    return out, {"assertions": len(assertions), "encrypted_assertions": len(encrypted),
                 "assertion_ids": [a.get("ID") for a in assertions]}


def collect(args):
    now = _time(args.now) if args.now else datetime.now(timezone.utc)
    if now is None:
        raise InputError("--now must be an ISO 8601 time")
    findings, stats = audit(decode(read_text(args.response)), now, args.audience, args.acs_url, args.max_minutes)
    notes = ["the signature value itself is not verified; test a modified message on an authorised target"]
    if not args.audience or not args.acs_url:
        notes.append("audience and recipient were only checked for presence; pass --audience and --acs-url")
    if stats.get("encrypted_assertions"):
        notes.append("an encrypted assertion cannot be read here: its content is unknown, not clean")
    if args.previous:
        old = decode(read_text(args.previous))
        if not re.search(r"<!DOCTYPE", old, re.I):
            before = {a.get("ID") for a in _all(parse(old), "Assertion")}
            for i in sorted(before & set(stats.get("assertion_ids") or [])):
                findings.append(finding("assertion-reused", "high", f"assertion {i} appears in both captures; if both "
                                        "logins succeeded, the service accepts replayed assertions"))
    return findings, stats, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--response", required=True, help="SAMLResponse value or decoded XML")
        ap.add_argument("--previous", help="an earlier captured response, to spot reuse")
        ap.add_argument("--audience", help="expected audience (entity ID of the service)")
        ap.add_argument("--acs-url", help="expected recipient (assertion consumer URL)")
        ap.add_argument("--max-minutes", type=int, default=60, help="longest accepted validity (default: 60)")
        ap.add_argument("--now", help="reference time, ISO 8601 (default: current time)")
    return run(argv, doc="Offline check of a captured SAML response.", schema=SCHEMA,
               configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
