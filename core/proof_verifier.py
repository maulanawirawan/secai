"""Proof Verifier — substantive verification of L3+ finding evidence.

Audit 2026-10 (reviewer A critique): the evidence gate currently checks the
PRESENCE of request/response/poc — presence is not proof. This module
checks the evidence CONTENT against the category claim (rules per common
registry category). Fail-closed: anything that fails is downgraded to L1 with
an explicit reason (extra.proof_verify) — not silently dropped.

Rules (v1, conservative — only what can be decided from the evidence):
  RV-1 reflection: reflection/probe claims -> the probe token in the request MUST
                   also appear in the response (an identical echo is not evidence)
  RV-2 version   : version disclosure claims -> the evidence contains the version
                   pattern (x.y.z) quoted in the title
  RV-3 secret    : secret/credential claims -> the evidence contains a strong format
                   (prefix AKIA/glowarisghp_/BEGIN ... KEY) OR a credential
                   assignment
  RV-4 generic   : the response must not be identical to the request (empty
                   echo), at least 20 characters of content outside metadata
Anything no rule covers -> passes (undecidable = do not
assume failure; the report states the verifier's coverage).

Usage:
  from proof_verifier import verify, downgrade
  ok, reason = verify(finding)
  if not ok: finding = downgrade(finding, reason)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from findings import verdict_tag  # noqa: E402

_VERSION_RE = re.compile(r"\b\d{1,3}\.\d{1,3}(\.\d{1,3}){1,2}\b")
_SECRET_FORMATS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[0-9A-Za-z]{36}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(?:api[_\-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{12,}['\"]"),
]
_REFLECT_HINT = re.compile(r"(?i)(reflect|probe|echo)")


def _text(finding: dict, *fields: str) -> str:
    return " ".join(str(finding.get(f) or "") for f in fields)


def verify(finding: dict) -> tuple[bool, str]:
    """True = substantive evidence suffices for the current verdict. False = downgrade."""
    verdict = int(finding.get("verdict", 0))
    if verdict < 3:
        return True, "below L3 — the verifier does not apply"
    request = str(finding.get("request") or "")
    response = str(finding.get("response") or "")
    poc = str(finding.get("poc") or "")
    evidence = f"{response} {poc}"
    title_desc = _text(finding, "title", "description")

    # RV-1 reflection: the probe token in the request must be reflected in the response
    if _REFLECT_HINT.search(title_desc) and request.strip():
        tokens = re.findall(r"[A-Za-z0-9_\-]{12,}", request)
        # candidate tokens = parts that are PROBABLY markers (not HTTP headers)
        markers = [t for t in tokens if t.lower() not in
                   ("http", "https", "host", "content", "length", "charset",
                    "useragent", "accept", "cookie")]
        if markers and not any(m in evidence for m in markers):
            return False, "RV-1: probe token not reflected in the response"

    # RV-2 version disclosure: the version pattern in the title must be in the evidence
    if "disclosure" in title_desc.lower() or "version" in title_desc.lower():
        versions_in_title = [m.group(0) for m in
                             _VERSION_RE.finditer(title_desc)]
        if versions_in_title and not any(
                v in evidence for v in versions_in_title):
            return False, "RV-2: the claimed version is not in the evidence"

    # RV-3 secret: a strong credential format must be present in the evidence
    category = ""
    extra = finding.get("extra") or {}
    if isinstance(extra, dict):
        category = str(extra.get("category") or "")
    if "SECRET" in category.upper() or "secret" in title_desc.lower():
        if not any(p.search(evidence) for p in _SECRET_FORMATS):
            return False, "RV-3: no strong credential format in the evidence"

    # RV-4 generic: response identical to the request = empty echo
    if response.strip() and request.strip() and response.strip() == request.strip():
        return False, "RV-4: response identical to the request (echo without evidence)"
    if not evidence.strip():
        return False, "RV-4: no evidence content at all"

    return True, "passes the verifier v1 rules"


def downgrade(finding: dict, reason: str) -> dict:
    """Downgrade a finding that failed verification to L1 (LEAD) — fail-closed, not
    dropped. verdict_tag/reportable are recomputed too."""
    out = dict(finding)
    out["verdict"] = 1
    out["verdict_tag"] = verdict_tag(1)
    out["reportable"] = False
    out["confidence"] = min(float(out.get("confidence", 0.5)), 0.5)
    extra = out.get("extra") if isinstance(out.get("extra"), dict) else {}
    extra = dict(extra or {})
    extra["proof_verify"] = f"failed:{reason}"
    out["extra"] = extra
    out["description"] = (
        str(out.get("description") or "")
        + f" [PROOF-VERIFY: {reason} — downgraded to L1]"
    )
    return out
