"""saml_response_audit — synthetic SAML responses, one defect at a time."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import saml_response_audit as m  # noqa: E402

DS = "http://www.w3.org/2000/09/xmldsig#"
NOW = "2026-12-23T10:00:00Z"


def _sig(ref, alg="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", extra=""):
    return (f'<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo><ds:SignatureMethod Algorithm="{alg}"/>'
            f'<ds:Reference URI="#{ref}"><ds:Transforms>{extra}</ds:Transforms>'
            '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></ds:Reference>'
            '</ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>')


def _assertion(aid="A1", sig=True, name="alice@own.test", aud="https://sp.test/meta",
               rcpt="https://sp.test/acs", end="2026-12-23T10:05:00Z", irt=' InResponseTo="R9"', sigx=None):
    aud_x = f"<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>" if aud else ""
    return (f'<saml:Assertion ID="{aid}"><saml:Issuer>https://idp.test</saml:Issuer>'
            + (sigx if sigx is not None else _sig(aid) if sig else "")
            + f'<saml:Subject><saml:NameID>{name}</saml:NameID><saml:SubjectConfirmation>'
            f'<saml:SubjectConfirmationData Recipient="{rcpt}" NotOnOrAfter="{end}"{irt}/>'
            '</saml:SubjectConfirmation></saml:Subject>'
            f'<saml:Conditions NotBefore="2026-12-23T09:59:00Z" NotOnOrAfter="{end}">{aud_x}</saml:Conditions>'
            '</saml:Assertion>')


def _resp(inner, irt=' InResponseTo="R9"', pre=""):
    return (pre + '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
            f'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="RESP" Destination="https://sp.test/acs"{irt}>'
            f'<saml:Issuer>https://idp.test</saml:Issuer>{inner}</samlp:Response>')


def _run(tmp_path, xml, *extra, raw=False):
    p, o = tmp_path / "r.txt", tmp_path / "o.json"
    p.write_text(xml if raw else base64.b64encode(xml.encode()).decode(), encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--response", str(p), "--now", NOW, "--audience", "https://sp.test/meta",
                   "--acs-url", "https://sp.test/acs", "--out", str(o), *extra])
    return code, ({f["check"] for f in json.loads(o.read_text(encoding="utf-8"))["findings"]} if o.exists() else None)


def test_correct_response_is_clean_in_both_encodings(tmp_path):
    assert _run(tmp_path, _resp(_assertion())) == (0, set())
    assert _run(tmp_path, _resp(_assertion()), raw=True) == (0, set())
    # signing only the response is allowed as well
    assert _run(tmp_path, _resp(_sig("RESP") + _assertion(sig=False)))[1] == set()


def test_unsigned(tmp_path):
    assert _run(tmp_path, _resp(_assertion(sig=False))) == (1, {"unsigned-assertion"})


def test_wrapping_shapes(tmp_path):
    two = _assertion("EVIL", sig=False, name="admin@own.test") + _assertion("A1")
    assert {"multiple-assertions", "unsigned-assertion"} <= _run(tmp_path, _resp(two))[1]
    foreign = _assertion("EVIL", sigx=_sig("A1"), name="admin@own.test")
    assert "signature-covers-other-element" in _run(tmp_path, _resp(foreign))[1]
    nested = _assertion("A1", sigx=_sig("A1").replace("</ds:Signature>", "<ds:Object>"
                        + _assertion("A2", sig=False) + "</ds:Object></ds:Signature>"))
    assert "assertion-in-unexpected-place" in _run(tmp_path, _resp(nested))[1]
    assert "duplicate-id" in _run(tmp_path, _resp(_assertion("A1") + _assertion("A1")))[1]


def test_comment_in_identifier(tmp_path):
    assert "comment-in-identifier" in _run(tmp_path, _resp(_assertion(name="admin@own.test<!---->.evil.test")))[1]


def test_conditions(tmp_path):
    assert "audience-missing" in _run(tmp_path, _resp(_assertion(aud="")))[1]
    assert "audience-mismatch" in _run(tmp_path, _resp(_assertion(aud="https://other.test")))[1]
    assert "recipient-mismatch" in _run(tmp_path, _resp(_assertion(rcpt="https://other.test/acs")))[1]
    assert "long-validity" in _run(tmp_path, _resp(_assertion(end="2026-12-25T10:00:00Z")))[1]
    assert "expired" in _run(tmp_path, _resp(_assertion(end="2026-12-23T09:59:30Z")))[1]
    assert "unsolicited-response" in _run(tmp_path, _resp(_assertion(irt=""), irt=""))[1]


def test_weak_algorithms_and_transforms(tmp_path):
    a = _assertion(sigx=_sig("A1", alg=DS + "rsa-sha1"))
    assert "weak-signature-algorithm" in _run(tmp_path, _resp(a))[1]
    a = _assertion(sigx=_sig("A1", alg=DS + "hmac-sha1"))
    assert "hmac-signature" in _run(tmp_path, _resp(a))[1]
    a = _assertion(sigx=_sig("A1", extra='<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"/>'))
    assert "dangerous-transform" in _run(tmp_path, _resp(a))[1]


def test_dtd_is_reported_without_parsing_it(tmp_path):
    code, checks = _run(tmp_path, _resp(_assertion(), pre='<!DOCTYPE x [<!ENTITY a "b">]>'))
    assert code == 1 and checks == {"dtd-present"}


def test_replay_between_two_captures(tmp_path):
    second = tmp_path / "two.xml"
    second.write_text(_resp(_assertion()), encoding="utf-8")
    assert "assertion-reused" in _run(tmp_path, _resp(_assertion()), "--previous", str(second))[1]


def test_garbage_is_an_input_error(tmp_path):
    assert _run(tmp_path, "hello", raw=True) == (2, None)
    assert _run(tmp_path, "<a/>") == (2, None)
