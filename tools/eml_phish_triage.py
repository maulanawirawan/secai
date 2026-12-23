"""[SAFETY: read-only] eml_phish_triage — OFFLINE triage of email headers for
phishing investigations (Received chain, SPF/DKIM/DMARC results, spoofing
indicators, dangerous attachments).

Mechanism (all findings = evidence-based LEADs, not final claims):
  - replyto-mismatch   : Reply-To != From (classic BEC indicator)
  - returnpath-mismatch: domain Return-Path != domain From
  - auth-verdict       : from Authentication-Results / Received-SPF
                         (fail/softfail/neutral/none — dmarc fail or
                         dkim fail = high; softfail/neutral/none =
                         medium); NO authentication result header =
                         meta.auth_missing (do not conclude it is clear)
  - lookalike-domain   : needs --legit (repeatable); homoglyph
                         (confusable map + digit swap, the domain looks
                         identical after normalisation) = critical; edit-
                         distance ratio >= 0.8 = high
  - url-display-mismatch: HTML link text contains a URL that differs
                         from the actual href
  - dangerous-attachment: executable/script/macro extensions, double
                         extensions (e.g. .pdf.exe = critical), the
                         SHA-256 hash of each attachment included

Headers with defects are still processed (defects recorded in meta.defects,
no crash). Fail-closed: empty file / no RFC5322 headers ->
exit 2. URLs & domains are shown defanged (evil[.]com) in display
fields; raw values only in machine evidence.

Usage:
  python tools/eml_phish_triage.py --eml phish.eml --out triage.json
  python tools/eml_phish_triage.py --eml m.eml --legit example-corp.com
Exit: 0 success (findings still exit 0); 2 input error.
"""
from __future__ import annotations

import argparse
import email
import email.policy
import email.utils
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.eml-phish-triage/1"

_RE_URL = re.compile(r"https?://[^\s<>\"']+")
_RE_HREF = re.compile(
    r"<a\s[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
    re.DOTALL | re.IGNORECASE)
_RE_TAG = re.compile(r"<[^>]+>")
_RE_AUTH = {
    "spf": re.compile(r"(?i)\bspf[=:\s]+(pass|fail|softfail|neutral|"
                      "none|temperror|permerror)"),
    "dkim": re.compile(r"(?i)\bdkim[=:\s]+(pass|fail|softfail|neutral|"
                       "none|temperror|permerror)"),
    "dmarc": re.compile(r"(?i)\bdmarc[=:\s]+(pass|fail|softfail|neutral|"
                        "none|temperror|permerror)"),
}
_RE_DMARC_P = re.compile(r"(?i)\bp[=:\s]+(none|quarantine|reject)")
_RE_RECEIVED = re.compile(
    r"(?i)from\s+([^\s(]+)\s*(?:\(([^)]*)\))?(?:.*?\bby\s+([^\s;]+))?")

_RE_RECEIVED_SPF = re.compile(
    r"(?i)\breceived-spf\s*[=:]\s*(pass|fail|softfail|neutral|none|"
    "temperror|permerror)")

# confusable single-char map (a common subset of Cyrillic/Greek homoglyphs +
# digit swaps common in phishing campaigns)
_CONFUSABLE = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ѕ": "s", "ԁ": "d", "κ": "k", "ν": "v",
    "0": "o", "1": "l", "3": "e", "5": "s", "8": "b", "4": "a",
}

_EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".cpl", ".js", ".jse",
             ".vbs", ".vbe", ".wsf", ".hta", ".jar", ".bat", ".cmd",
             ".ps1", ".lnk", ".iso", ".img"}
_MACRO_EXT = {".docm", ".xlsm", ".xlam", ".dotm", ".pptm", ".xlm"}
_ARCHIVE_EXT = {".zip", ".rar", ".7z", ".cab"}

_UNPARSED_SAMPLE_MAX = 20


def _defang(value: str) -> str:
    """Display defang: evil[.]com / hxxp so it cannot be clicked."""
    out = value.replace(".", "[.]")
    return out.replace("://", "[://]")


def _domain_of(addr: str | None) -> str:
    if not addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().rstrip(".")


def _normalize_domain(dom: str) -> str:
    return "".join(_CONFUSABLE.get(c, c) for c in dom.lower())


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def parse_auth(texts: list[str]) -> dict:
    """Collect SPF/DKIM/DMARC verdicts from Authentication-Results headers
    (there may be several; take the WORST) + Received-SPF."""
    verdicts: dict[str, str] = {}
    sources: list[str] = []
    rank = {"fail": 5, "temperror": 4, "permerror": 3, "softfail": 2,
            "neutral": 2, "none": 1, "pass": 0}
    for text in texts:
        sources.append(text.strip()[:200])
        for method, rx in _RE_AUTH.items():
            m = rx.search(text)
            if not m:
                continue
            verdict = m.group(1).lower()
            old = verdicts.get(method)
            if old is None or rank.get(verdict, 0) > rank.get(old, 0):
                verdicts[method] = verdict
    return verdicts, sources


def _worst(methods: dict) -> tuple[str, str] | None:
    """The worst (method, verdict) by rank."""
    rank = {"fail": 5, "temperror": 4, "permerror": 3, "softfail": 2,
            "neutral": 2, "none": 1, "pass": 0}
    best = None
    for method, verdict in methods.items():
        if best is None or rank.get(verdict, 0) > rank.get(best[1], 0):
            best = (method, verdict)
    return best


def _received_chain(msg: email.message.Message) -> list[dict]:
    hops: list[dict] = []
    received = msg.get_all("Received") or []
    for raw in reversed(received):  # bottom = earliest
        raw = " ".join(str(raw).split())
        entry: dict = {"raw": raw[:300]}
        m = _RE_RECEIVED.search(raw)
        if m:
            entry["from"] = m.group(1).rstrip(",;")
            detail = (m.group(2) or "")
            ipm = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", detail)
            if ipm:
                entry["ip"] = ipm.group(1)
            if m.group(3):
                entry["by"] = m.group(3).rstrip(",;")
        hops.append(entry)
    return hops


def _attachments(msg: email.message.Message) -> list[dict]:
    out: list[dict] = []
    for part in msg.walk():
        fname = part.get_filename()
        disp = part.get_content_disposition()
        if not fname and disp != "attachment":
            continue
        payload = b""
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        entry: dict = {
            "name": fname or "(no name)",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest() if payload
                      else None,
        }
        low = (fname or "").lower()
        exts = [s for s in Path(low).suffixes]
        entry["extensions"] = exts
        if any(e in _EXEC_EXT for e in exts):
            entry["risk"] = "executable-script"
        elif any(e in _MACRO_EXT for e in exts):
            entry["risk"] = "macro-capable"
        elif any(e in _ARCHIVE_EXT for e in exts):
            entry["risk"] = "archive"
        # double extension: document/archive then executable (a.pdf.exe)
        if len(exts) >= 2 and exts[-1] in _EXEC_EXT:
            entry["risk"] = "double-extension"
        out.append(entry)
    return out


def _urls_and_mismatch(msg: email.message.Message) -> tuple[list[str],
                                                            list[dict]]:
    urls: list[str] = []
    mismatches: list[dict] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        if not isinstance(content, str):
            continue
        for u in _RE_URL.findall(content):
            if u not in urls:
                urls.append(u)
        if ctype == "text/html":
            for href, display in _RE_HREF.findall(content):
                plain = _RE_TAG.sub("", display).strip()
                shown = _RE_URL.findall(plain)
                if shown and shown[0].rstrip(".?!,;)") != href.rstrip(
                        ".?!,;)"):
                    mismatches.append({
                        "display": shown[0][:200],
                        "href": href[:200]})
    return urls, mismatches


def triage_file(path: Path, legit: list[str] | None = None) -> dict:
    raw = path.read_bytes()
    if not raw.strip():
        raise ValueError("empty file")
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    if not msg.keys():
        raise ValueError("no RFC5322 headers parsed")

    from_addr = email.utils.parseaddr(str(msg.get("From", "")))[1]
    reply_to = email.utils.parseaddr(str(msg.get("Reply-To", "")))[1]
    return_path = str(msg.get("Return-Path", "")).strip()
    from_dom = _domain_of(from_addr)

    findings: list[dict] = []

    # 1. Reply-To mismatch
    if reply_to and from_addr and reply_to != from_addr:
        findings.append({
            "type": "replyto-mismatch", "severity": "high",
            "detail": "Reply-To differs from From (classic "
                      "BEC/spoofing indicator)",
            "evidence": {"from": _defang(from_addr),
                         "reply_to": _defang(reply_to)},
        })

    # 2. Return-Path domain mismatch
    rp_dom = _domain_of(return_path.strip("<>"))
    if rp_dom and from_dom and rp_dom != from_dom:
        findings.append({
            "type": "returnpath-mismatch", "severity": "medium",
            "detail": "Return-Path domain differs from the From domain "
                      "(foreign bounce domain)",
            "evidence": {"from_domain": _defang(from_dom),
                         "returnpath_domain": _defang(rp_dom)},
        })

    # 3. authentication verdict WRITTEN in the headers
    ar_headers = [str(x) for x in (msg.get_all("Authentication-Results")
                                   or [])]
    r_spf = [str(x) for x in (msg.get_all("Received-SPF") or [])]
    verdicts, ar_sources = parse_auth(ar_headers)
    for h in r_spf:
        m = _RE_RECEIVED_SPF.search(h)
        if m and "spf" not in verdicts:
            verdicts["spf"] = m.group(1).lower()
    dmarc_p = None
    for h in ar_headers:
        mp = _RE_DMARC_P.search(h)
        if mp:
            dmarc_p = mp.group(1).lower()
            break

    auth_missing = not verdicts
    if verdicts:
        worst = _worst(verdicts)
        assert worst is not None
        method, verdict = worst
        sev = None
        if verdict == "fail":
            sev = "high"
        elif verdict in ("softfail", "neutral", "none", "permerror",
                         "temperror"):
            sev = "medium"
        if sev:
            findings.append({
                "type": "auth-verdict", "severity": sev,
                "detail": f"written authentication result: {method}="
                          f"{verdict}",
                "evidence": {"verdicts": verdicts,
                             "dmarc_policy": dmarc_p,
                             "sources": ar_sources[:_UNPARSED_SAMPLE_MAX]},
            })

    # 4. lookalike / homoglyph (needs --legit)
    if legit and from_dom:
        norm = _normalize_domain(from_dom)
        for target in legit:
            t = target.strip().lower()
            if not t:
                continue
            if from_dom == t:
                continue
            if norm == t:
                findings.append({
                    "type": "lookalike-domain", "severity": "critical",
                    "detail": f"From domain is a homoglyph of {t} "
                              "(identical after confusable normalisation)",
                    "evidence": {"from_domain": _defang(from_dom),
                                 "legit": t},
                })
                break
            ratio = 1.0 - _levenshtein(norm, t) / max(len(norm),
                                                      len(t))
            if ratio >= 0.8:
                findings.append({
                    "type": "lookalike-domain", "severity": "high",
                    "detail": f"From domain resembles {t} "
                              f"(similarity ratio {ratio:.0%})",
                    "evidence": {"from_domain": _defang(from_dom),
                                 "legit": t,
                                 "similarity": round(ratio, 3)},
                })
                break

    # 5. URL display vs href
    urls, mismatches = _urls_and_mismatch(msg)
    for mm in mismatches[:_UNPARSED_SAMPLE_MAX]:
        findings.append({
            "type": "url-display-mismatch", "severity": "high",
            "detail": "link text contains a URL that differs from the actual "
                      "href",
            "evidence": {"display": _defang(mm["display"]),
                         "href": _defang(mm["href"])},
        })

    # 6. risky attachments
    attachments = _attachments(msg)
    for att in attachments:
        risk = att.get("risk")
        if not risk:
            continue
        sev = "critical" if risk == "double-extension" else "high"
        findings.append({
            "type": "dangerous-attachment", "severity": sev,
            "detail": f"risky attachment ({risk}): {att['name'][:80]}",
            "evidence": {"name": att["name"], "size": att["size"],
                         "sha256": att["sha256"],
                         "extensions": att["extensions"]},
        })

    defects = [f"{d.__class__.__name__}" for d in getattr(
        msg, "defects", [])]
    hops = _received_chain(msg)

    out: dict = {
        "schema": SCHEMA,
        "file": str(path),
        "subject": str(msg.get("Subject", ""))[:200],
        "from": _defang(from_addr),
        "to": _defang(str(msg.get("To", ""))[:200]),
        "date": str(msg.get("Date", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "reply_to": _defang(reply_to) if reply_to else None,
        "return_path": _defang(return_path) if return_path else None,
        "x_originating_ip": str(msg.get("X-Originating-IP", "")) or None,
        "hops": len(hops),
        "received_chain": hops,
        "auth_verdicts": verdicts,
        "auth_missing": auth_missing,
        "url_count": len(urls),
        "urls_display": [_defang(u) for u in urls[:50]],
        "attachment_count": len(attachments),
        "attachments": attachments,
        "finding_count": len(findings),
        "findings": findings,
        "meta": {"defects": defects,
                 "legit_domains": [_defang(x) for x in (legit or [])]},
        "note": "all findings = header triage LEADs, not a final "
                "decision; auth verdicts are only what is written in the headers "
                "(not active verification)",
        "read_only": True,
    }
    if auth_missing:
        out["note"] += ("; no Authentication-Results — do NOT "
                        "conclude it is clear")
    return out


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="Email header (.eml) triage for phishing "
                    "phishing (read-only, ZERO network)")
    ap.add_argument("--eml", required=True,
                    help="raw email file (.eml / from Show original)")
    ap.add_argument("--legit", action="append", default=[],
                    help="legitimate domain for lookalike/homoglyph detection "
                         "(repeatable)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.eml)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    try:
        result = triage_file(path, args.legit or None)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
