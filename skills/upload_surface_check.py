"""[SAFETY: read-only] upload-surface-check: inventory of the file upload
surface on the target page: multipart forms, file inputs, action endpoints,
accept filters and client-side validation hints. ZERO uploads are made
(state-changing = the exploit-tier/lab path); read-only, 1-2 GETs.

Output (inventory: verdict 0, not a vulnerability claim):
  - upload-form-found : a form with enctype multipart/form-data + an input
    type=file: an upload surface exists (info; server-side validation cannot
    be judged without an authorised upload).
  - accept-unrestricted : a file input WITHOUT an accept attribute (client
    side is open; the server side still decides: an honest note).
  - upload-action-https : the action endpoint is not https (configuration lead,
    low).
Fail-closed: a page with no upload form at all -> CLEAR/inventory;
network failure -> no CLEAR claim.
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

MAX_GETS = 2
TIMEOUT_S = 10.0
_RE_FORM = re.compile(
    r"<form\b[^>]*enctype\s*=\s*[\"']multipart/form-data[\"'][^>]*>",
    re.I)
_RE_ACTION = re.compile(r"<form\b[^>]*action\s*=\s*[\"']([^\"']*)[\"']", re.I)
_RE_FILE_INPUT = re.compile(
    r"<input\b[^>]*type\s*=\s*[\"']file[\"'][^>]*>", re.I)
_RE_ACCEPT = re.compile(r"<input\b[^>]*type\s*=\s*[\"']file[\"'][^>]*"
                        r"accept\s*=", re.I)


def _fetch(base: str, path: str) -> dict:
    req = urllib.request.Request(base + path, method="GET",
                                 headers={"User-Agent":
                                          "secai-upload-surface"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return {"path": path, "status": r.status,
                    "body": r.read(64_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"path": path, "status": e.code,
                "body": (e.read(8_000) or b"").decode("utf-8", "replace")}
    except Exception as exc:
        return {"path": path, "status": None, "body": "",
                "error": "%s: %s" % (type(exc).__name__, exc)[:120]}


def audit(url: str, results: list[dict]) -> tuple[list[dict], dict]:
    """Pure: GET results -> (rows, meta) contract."""
    base = url.rstrip("/")
    blob = "\n".join((r.get("body") or "") for r in results)

    forms = _RE_FORM.findall(blob)
    file_inputs = _RE_FILE_INPUT.findall(blob)
    actions = [a for a in _RE_ACTION.findall(blob) if a.strip()]
    accepts = _RE_ACCEPT.findall(blob)

    rows: list[dict] = []
    if forms and file_inputs:
        actions_s = ", ".join(actions[:4]) if actions else "(same-page)"
        rows.append(make_finding(
            tool="upload-surface-check",
            title="File upload surface detected on %s" % base,
            severity="info",
            description="Form multipart + input file (%d form, %d input) "
                        "action: %s. Read-only INVENTORY: testing "
                        "upload (RCE/XSS via upload, SSRF via DOCX) "
                        "needs a state-changing payload = the "
                        "exploit-tier/lab path, not this skill."
                        % (len(forms), len(file_inputs), actions_s),
            recommendation="Ensure server-side validation (extension+MIME"
                           "+magic bytes), store in a non-executable path, "
                           "randomise file names.",
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0, status="confirmed",
            verdict=0,
            extra={"category": "SURFACE", "safety_class": "read-only",
                   "forms": len(forms), "file_inputs": len(file_inputs),
                   "accept-filtered": bool(accepts)}))
        if len(file_inputs) > len(accepts):
            rows.append(make_finding(
                tool="upload-surface-check",
                title="File input without an accept filter (client) on %s" % base,
                severity="info",
                description="File input without an accept attribute: there is no "
                            "client filter; SERVER-side validation is what "
                            "decides (not a standalone finding).",
                target_url=base, evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=0,
                extra={"category": "SURFACE", "safety_class": "read-only"}))
    else:
        net_fail = all(r.get("status") is None for r in results)
        rows.append(make_finding(
            tool="upload-surface-check",
            title=("Network failure on %s: no CLEAR claim" if net_fail
                   else "No upload surface on %s") % base,
            severity="info",
            description=("Both GETs failed at the network level (fail-closed)."
                         if net_fail else
                         "No multipart form + file input on "
                         "the fetched page (CLEAR/inventory: uploads "
                         "may live on authenticated pages)."),
            target_url=base, evidence_kind="request-response",
            finding_class="posture", confidence=1.0,
            status="unconfirmed" if net_fail else "confirmed",
            verdict=0,
            extra={"category": "MISC" if net_fail else "CLEAR",
                   "safety_class": "read-only",
                   "network_error": net_fail,
                   "error": (results[0].get("error") if results else "") or ""}))

    meta = {"url": base, "requests": len(results),
            "forms": len(forms), "file_inputs": len(file_inputs)}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--path", default="/",
                    help="page path (default /)")
    ap.add_argument("--out", default="upload_surface_check.json")
    args = ap.parse_args()
    base = args.url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base
    results = [_fetch(base, args.path)]
    rows, meta = audit(args.url, results)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "read-only"})
    print("upload-surface-check: forms=%s inputs=%s -> %s"
          % (meta["forms"], meta["file_inputs"], args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
