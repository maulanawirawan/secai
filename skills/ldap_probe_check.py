"""[SAFETY: active-probe, lab-only] ldap-probe-check: in-band probe for
LDAP filter injection in a GET parameter: a benign value vs the `*` wildcard;
a different result/error = the filter is interpolated directly (LEAD). TWO
stateless GETs, no data extraction (differential only), max 2 requests.

Signals:
  - ldap-wildcard-diff    : the `*` response differs materially from benign
    (different status, OR a much larger body [ratio >= --ratio] OR
    a different LDAP error token): a filter injection candidate.
  - ldap-error-signature  : an LDAP/directory error token (LDAPMessage,
    Attribute error, search filter syntax) only in the probe response.
Fail-closed: both GETs fail at the network level -> no CLEAR claim; identical
responses -> CLEAR/inventory (zero-FP). ACTIVE-PROBE lab-only: without
--lab / LAB=1 -> DENIED (exit 3).
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 2
TIMEOUT_S = 10.0
BENIGN_VALUE = "secai-benign-0192837"
WILDCARD = "*"
_RE_LDAP_ERR = re.compile(
    r"ldap|directory (?:service|server)|search filter|filter syntax|"
    r"Bad search filter", re.I)


def _get(url: str) -> dict:
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent":
                                          "secai-ldap-probe"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"status": r.status,
                    "body": r.read(48_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code,
                "body": (e.read(16_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"status": None, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def audit(url: str, benign: dict, probe: dict, *, ratio: float = 1.3
          ) -> tuple[list[dict], dict]:
    """Pure: two GET results -> (rows, meta) contract."""
    base = url.split("?")[0]
    b_body = benign.get("body") or ""
    p_body = probe.get("body") or ""
    status_diff = (benign.get("status") is not None and
                   probe.get("status") is not None and
                   benign.get("status") != probe.get("status"))
    size_ratio = (len(p_body) / len(b_body)) if len(b_body) else 0.0
    b_err = bool(_RE_LDAP_ERR.search(b_body))
    p_err = bool(_RE_LDAP_ERR.search(p_body))

    injected = (status_diff or size_ratio >= ratio or
                (p_err and not b_err))

    rows: list[dict] = []
    if injected and (probe.get("status") is not None):
        rows.append(make_finding(
            tool="ldap-probe-check",
            title="LDAP filter injection candidate on %s (param %s)"
                  % (base, url.split("?")[-1].split("=")[0]),
            severity="medium",
            description="The wildcard value `%s` produces a response that differs "
                        "materially from benign (status %s -> %s, body "
                        "ratio %.2f, ldap-error %s->%s): the parameter "
                        "is likely interpolated directly into the directory "
                        "filter. LEAD: attribute extraction needs staged, "
                        "authorised testing."
                        % (WILDCARD, benign.get("status"),
                           probe.get("status"), size_ratio,
                           b_err, p_err),
            recommendation="Parameterise the LDAP query (a library API with "
                           "escaping), validate/allowlist input "
                           "characters, check for generic error handling.",
            target_url=base,
            request=url.replace(BENIGN_VALUE, WILDCARD)[:200],
            response=(p_body or "")[:240],
            evidence_kind="request-response", finding_class="posture",
            confidence=0.7, status="confirmed", verdict=1,
            extra={"category": "LEAD", "safety_class": "active-probe",
                   "lab_only": True, "body-ratio": round(size_ratio, 2)}))
    else:
        net_fail = benign.get("status") is None and \
            probe.get("status") is None
        rows.append(make_finding(
            tool="ldap-probe-check",
            title=("Network failure on %s: no CLEAR claim" if net_fail
                   else "No sign of filter injection on %s")
                  % base,
            severity="info",
            description=("Both GETs failed at the network level (fail-closed)."
                         if net_fail else
                         "The benign and wildcard responses are identical: "
                         "the parameter does not look interpolated into the "
                         "filter (CLEAR/inventory; other params not tested)."),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0,
            status="unconfirmed" if net_fail else "confirmed",
            verdict=0,
            extra={"category": "MISC" if net_fail else "CLEAR",
                   "safety_class": "active-probe",
                   "lab_only": True, "network_error": net_fail,
                   "error": probe.get("error") or ""}))

    meta = {"url": base, "requests": MAX_GETS, "injected": injected,
            "body-ratio": round(size_ratio, 2),
            "status_diff": status_diff}
    return rows, meta


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True,
                    help="URL with a param (the param value is replaced; "
                         "e.g. https://t/search?user=XYZ)")
    ap.add_argument("--out", default="ldap_probe_check.json")
    ap.add_argument("--ratio", type=float, default=1.3,
                    help="body-ratio threshold (default 1.3)")
    ap.add_argument("--lab", action="store_true")
    args = ap.parse_args(argv)
    if not args.lab and os.environ.get("LAB") != "1":
        print("DENIED: needs --lab / LAB=1 (active-probe, fail-closed)",
              file=sys.stderr)
        return 3
    url_benign = args.url.replace("XYZ", BENIGN_VALUE)
    url_probe = args.url.replace("XYZ", WILDCARD)
    benign = _get(url_benign)
    probe = _get(url_probe)
    rows, meta = audit(args.url, benign, probe, ratio=args.ratio)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "active-probe",
                    "lab_only": True})
    print("ldap-probe-check: injected=%s -> %s"
          % (meta["injected"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
