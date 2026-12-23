"""[F3] Categorical PDF report generator via Typst.

Consumes findings.json (single entry point) -> categorical PDF + per-tool precision
metrics + indicative compliance mapping + retest delta (--compare).
Target: render <2 s, footprint pipeline <50 MB (typst binary ~20 MB,
no headless browser).

How it works: the generator writes data.json + the typst template to a temporary
build folder, then runs `typst compile` — finding text NEVER enters as
typst markup (free of injection/escaping issues).

Usage:
  python tools/report_pdf.py --findings findings/tier0-example/findings.json \
      --out findings/tier0-example/report.pdf \
      [--compare findings/old-run/findings.json] \
      [--title "..." --subtitle "..."]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "tools"))
from findings import MIN_REPORT_LEVEL  # noqa: E402
import triage_advisor  # noqa: E402  (F24 learning loop)
import threat_model  # noqa: E402  (F74 per-program context)

def _resolve_typst() -> str | None:
    """Find the typst executable: env SECAI_TYPST -> vendored binary
    (tools/bin, Windows) -> PATH. None = unavailable (main() fails
    with a clear message — fail-closed)."""
    env = os.environ.get("SECAI_TYPST")
    if env and Path(env).exists():
        return env
    # vendored only for Windows — on linux, a typst.exe COPIED into the
    # image cannot run (subprocess fails silently with exit 1); use PATH.
    if sys.platform == "win32":
        vendored = (ROOT / "tools" / "bin"
                    / "typst-x86_64-pc-windows-msvc" / "typst.exe")
        if vendored.exists():
            return str(vendored)
    return shutil.which("typst")


TYPST = _resolve_typst()
TEMPLATE = ROOT / "tools" / "report_template.typ"

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Strict contract for pre-render validation (fail-closed)
STRICT_SEVERITIES = {"critical", "high", "medium", "low", "info"}
STRICT_VERDICTS = {-1, 0, 1, 2, 3, 4, 5}

LADDER = [
    {"level": "L0", "name": "OBSERVED", "desc": "Observed fact (inventory/posture), not a vulnerability claim."},
    {"level": "L1", "name": "SUSPECTED (LEAD)", "desc": "A reasonable lead — not yet proven; verify further with authorisation."},
    {"level": "L2", "name": "REPRODUCED", "desc": "Reproduced once in a controlled environment."},
    {"level": "L3", "name": "DETERMINISTICALLY VERIFIED", "desc": "Deterministic request-response evidence; reportable."},
    {"level": "L4", "name": "IMPACT VERIFIED", "desc": "Real impact proven (e.g. exposed data is readable)."},
    {"level": "L5", "name": "BLIND VALIDATED", "desc": "Validated by a third party/recipient without needing internal details."},
    {"level": "L-x", "name": "REJECTED", "desc": "Rejected (proven false positive) — recorded as discipline."},
]

# [F42] Plain-language layer: simple buckets MAPPED
# deterministically from the verdict ladder (no extra judgement beyond the
# evidence). A lay reader only needs to know: what can be fully trusted,
# what still needs a human to check, what is clean, and what
# could not be assessed because the tool failed.
PLAIN_GUIDE = [
    {"key": "proven", "label": "PROVEN", "color": "166534",
     "meaning": "Strong, repeatable evidence (PoC). May be reported "
                "as an official finding."},
    {"key": "check", "label": "NEEDS CHECKING", "color": "b45309",
     "meaning": "An early indication worth a human check. May NOT yet "
                "be called a vulnerability."},
    {"key": "clean", "label": "CLEAN", "color": "1f2937",
     "meaning": "Already checked; no problem observed (or a neutral "
                "inventory note)."},
    {"key": "unassessed", "label": "CANNOT BE ASSESSED", "color": "6b7280",
     "meaning": "The tool failed to collect data (network/timeout/opt-in). "
                "Not a finding — repeat when conditions are healthy."},
    {"key": "filtered", "label": "FILTERED", "color": "6b7280",
     "meaning": "A suspicion proven WRONG (false positive) — filtered "
                "out as discipline."},
]

PLAIN_WHY = {
    "proven": "Meaning: a weakness proven with repeatable evidence "
              "— worth reporting.",
    "check": "Meaning: an early lead only — manual checking is required "
             "before calling it a vulnerability.",
    "clean": "Meaning: the check finished with no problem observed.",
    "unassessed": "Meaning: not assessed because data collection failed "
                  "— not a finding.",
    "filtered": "Meaning: already proven wrong (false positive) — not "
                "part of the claims.",
}


def plain_status(r: dict) -> str:
    """Deterministic mapping of a findings row -> plain-language bucket.
    Decision order: L-x first (filtered), then status, then the ladder."""
    if r.get("verdict", 0) == -1:
        return "filtered"
    if r.get("status") != "confirmed":
        return "unassessed"
    v = r.get("verdict", 0)
    if v >= MIN_REPORT_LEVEL:
        return "proven"
    if v >= 1:
        return "check"
    return "clean"


def plain_fields(r: dict) -> dict:
    key = plain_status(r)
    g = next(b for b in PLAIN_GUIDE if b["key"] == key)
    return {"plain_label": g["label"], "plain_color": g["color"],
            "plain_why": PLAIN_WHY[key]}


# ---------------------------------------------------------------------------
# [F75 STEP N] Specific manual verification steps for pure posture
# leads (absence/presence = fact, CANNOT be raised to L2/L3). Key = title
# pattern; every entry must contain the exact URL/setting + pass/
# fail criteria. A generic fallback guarantees EVERY lead gets steps — without
# changing the verdict at all (this is report quality, not an evidence upgrade).
# ---------------------------------------------------------------------------
_MANUAL_HEADER_HINTS = {
    "strict-transport-security": "HSTS",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "content-security-policy": "Content-Security-Policy",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

# lowercase title alias -> header key (e.g. "No HSTS on https host")
_MANUAL_ALIASES = {
    "strict-transport-security": "strict-transport-security",
    "hsts": "strict-transport-security",
    "x-frame-options": "x-frame-options",
    "xfo": "x-frame-options",
    "x-content-type-options": "x-content-type-options",
    "nosniff": "x-content-type-options",
    "content-security-policy": "content-security-policy",
    "csp": "content-security-policy",
    "referrer-policy": "referrer-policy",
    "permissions-policy": "permissions-policy",
}


def _manual_steps_for(header: str, target: str) -> list[str] | None:
    """Generic steps per security header (clear pass/fail criteria)."""
    hint = _MANUAL_HEADER_HINTS.get(header.lower())
    if not hint:
        return None
    t = target or "<URL target>"
    if hint == "HSTS":
        return [
            f"Run `curl -sI {t}` (or DevTools → Network → "
            "Response Headers).",
            "Look for the `Strict-Transport-Security` header.",
            "Pass: the header is present (e.g. `max-age=31536000; includeSubDomains`). "
            "Fail: missing — enable HSTS in the server/CDN panel.",
        ]
    if hint == "X-Frame-Options":
        return [
            f"Run `curl -sI {t}`.",
            "Look for `X-Frame-Options` (or CSP `frame-ancestors`).",
            "Pass: `DENY`/`SAMEORIGIN` (or frame-ancestors 'none'). "
            "Fail: missing — add the header on the server/CDN.",
        ]
    if hint == "X-Content-Type-Options":
        return [
            f"Run `curl -sI {t}`.",
            "Look for `X-Content-Type-Options`.",
            "Pass: its value is `nosniff`. Fail: missing — add the "
            "header di server/CDN.",
        ]
    if hint == "Content-Security-Policy":
        return [
            f"Run `curl -sI {t}` and read the `Content-Security-Policy` value.",
            "A bare `upgrade-insecure-requests` value does NOT restrict "
            "script sources — check for a strict `default-src`/`script-src`.",
            "Pass: a strict policy without `unsafe-inline`. Fail: "
            "absent/empty — build a strict CSP and test it in Report-Only mode first.",
        ]
    return [
        f"Run `curl -sI {t}`.",
        f"Look for the `{hint}` header.",
        f"Pass: the header is set. Fail: missing — add `{hint}` "
        "in the server/CDN configuration.",
    ]


def manual_verification(r: dict) -> list[str]:
    """Three manual verification steps for leads (NEEDS CHECKING) — deterministic
    from the row metadata; does NOT change the verdict. Non-leads = empty."""
    if plain_status(r) != "check":
        return []
    title = (r.get("title") or "")
    tl = title.lower()
    target = r.get("target_url") or r.get("target") or ""
    steps: list[str] | None = None

    # 1) missing security header (banner-posture / http-security-headers)
    # greedy `.*` = the LAST column (the title contains a URL with `https:`
    # inside — a non-greedy trap, caught by a test)
    m = re.search(r"security header absent .*:\s*(.+)$", tl)
    if m:
        steps = _manual_steps_for(m.group(1).strip(), target)
    if steps is None:
        for alias, key in _MANUAL_ALIASES.items():
            if alias in tl:
                steps = _manual_steps_for(key, target)
                break
    # 2) DNS/email posture class
    if steps is None and "spf" in tl:
        host = target.split("//")[-1].strip("/") or "<domain>"
        steps = [
            f"Run `nslookup -type=TXT {host}` (or `dig TXT {host} "
            "+short`).",
            "Look for a TXT record starting with `v=spf1`.",
            "Pass: `v=spf1` exists (ideally ending in `-all`). Fail: "
            "missing — add an SPF record in DNS (list every official "
            "sender: web host + email services).",
        ]
    if steps is None and "dmarc" in tl:
        host = target.split("//")[-1].strip("/") or "<domain>"
        steps = [
            f"Run `nslookup -type=TXT _dmarc.{host}`.",
            "Look for the `v=DMARC1` record and the `p=` value.",
            "Pass: `p=quarantine` or `p=reject`. Fail: missing or "
            "`p=none` — add/tighten the DMARC record (start with `p=none` "
            "plus `rua=`, raise it gradually).",
        ]
    if steps is None and "mta-sts" in tl:
        host = target.split("//")[-1].strip("/") or "<domain>"
        steps = [
            f"Run `nslookup -type=TXT _mta-sts.{host}`.",
            f"Open `https://mta-sts.{host}/.well-known/mta-sts.txt`.",
            "Pass: the TXT policy id AND the policy file exist. Fail: either "
            "is empty — deploy MTA-STS (`testing` mode first, then "
            "`enforce`).",
        ]
    if steps is None and re.search(r"\bcaa\b", tl):
        host = target.split("//")[-1].strip("/") or "<domain>"
        steps = [
            f"Run `nslookup -type=CAA {host}`.",
            "Look for `0 issue \"...\"` / `issuewild` records.",
            "Pass: CAA restricts the issuing CAs. Fail: "
            "missing — add a CAA record in DNS.",
        ]
    # 3) application class (WordPress etc.)
    if steps is None and ("xml-rpc" in tl or "xmlrpc" in tl):
        x = (target.rstrip("/") or "<URL target>")
        if not x.endswith("/xmlrpc.php"):
            x = x + "/xmlrpc.php"
        steps = [
            f"Open `{x}` in a browser (without credentials).",
            "Observe the response code/status (405 = endpoint alive but the "
            "GET method is rejected; 200 = alive; 403/404 = blocked).",
            "Pass (closed): 403/404/edge block. Fail (open): 200/405 "
            "— disable/restrict XML-RPC (the `xmlrpc_enabled` filter, block the "
            "path on the server, or a WAF rule).",
        ]
    if steps is None and "login" in tl and "wordpress" in tl:
        x = (target.rstrip("/") or "<URL target>")
        if not x.endswith("/wp-login.php"):
            x = x + "/wp-login.php"
        steps = [
            f"Open `{x}` in a browser (without credentials).",
            "Observe whether the login form renders freely.",
            "Pass: restricted (403/password protection/CAPTCHA). Fail: the form "
            "is open — add login attempt limits, 2FA and per-IP "
            "protection (security plugin/WAF).",
        ]
    if steps is None and ("security.txt" in tl
                          and ("no " in tl or "missing" in tl)):
        host = target.split("//")[-1].strip("/") or "<domain>"
        steps = [
            f"Open `https://{host}/.well-known/security.txt` (fallback "
            f"`https://{host}/security.txt`).",
            "Check the status + the `Contact:` and `Expires:` fields.",
            "Pass: 200 with complete fields (RFC 9116). Fail: 404 — "
            "publish security.txt so researchers know the reporting channel.",
        ]
    # 4) throttling/antibot class
    if steps is None and ("rate-limit" in tl or "throttling" in tl):
        t = target or "<URL target>"
        steps = [
            f"From one test machine, send ~10 quick sequential GETs to `{t}` "
            "(curl loop / a small load tool — WITHOUT credentials).",
            "Observe the response codes + `retry-after`/`x-ratelimit-*` headers.",
            "Pass: 429/46x or rate-limit headers appear. Fail: all "
            "2xx without headers — enable per-IP/identity rate limits at the "
            "edge (WAF/CDN/panel hosting).",
        ]
    if steps is None and "deterministic" in tl:
        t = target or "<URL target>"
        steps = [
            f"Load `{t}` twice in a private window; compare the page "
            "source (Ctrl+U).",
            "Look for a per-request nonce/token/variance in the HTML or a "
            "per-session cookie.",
            "Pass: there is per-request variance. Fail: byte-identical — "
            "inject a nonce/per-request variance and bind the token to the "
            "session.",
        ]
    # 5) generic fallback — EVERY lead must get steps
    if steps is None:
        rec = (r.get("recommendation") or "").strip()
        desc = (r.get("description") or "").strip()
        steps = [
            f"Open `{target or '<target URL on this row>'}` and observe "
            "the behaviour the finding describes.",
            f"Check manually per the recommendation: {rec or desc[:160]}.",
            "Pass: the described condition is no longer observed. Fail: "
            "still observed — apply the recommendation then rescan.",
        ]
    return [f"{i}. {s}" for i, s in enumerate(steps, 1)]


def plain_bottom_line(counts: dict) -> str:
    parts = [f"of {sum(counts.values())} findings",
             f"{counts['proven']} PROVEN",
             (f"{counts['check']} still NEED CHECKING by a human "
              "(each comes with 3 manual verification steps)"),
             f"{counts['clean']} CLEAN"]
    if counts["unassessed"]:
        parts.append(f"{counts['unassessed']} CANNOT BE ASSESSED "
                     "(tool failed)")
    if counts["filtered"]:
        parts.append(f"{counts['filtered']} FILTERED (false positive)")
    return ("Reading it is simple — " + ", ".join(parts)
            + ". Only PROVEN status may become an official report; "
              "the rest are working leads, not conclusions.")


# Indicative CWE -> compliance framework mapping (not an audit)
COMPLIANCE_MAP = {
    "CWE-290": ("PCI DSS 6.4.3/8.3", "CC6.1", "A.8.4/A.5.14"),
    "CWE-319": ("PCI DSS 4.2.1", "CC6.7", "A.8.24"),
    "CWE-693": ("PCI DSS 1.2/2.2", "CC6.1", "A.8.9"),
    "CWE-200": ("PCI DSS 1.3.2", "CC6.5", "A.8.9"),
    "CWE-79": ("PCI DSS 6.2.4", "CC8.1", "A.8.28"),
    "CWE-89": ("PCI DSS 6.2.4", "CC8.1", "A.8.28"),
    "CWE-798": ("PCI DSS 8.3.2", "CC6.1", "A.8.5"),
    "CWE-522": ("PCI DSS 8.3.2", "CC6.1", "A.8.5"),
    "CWE-614": ("PCI DSS 4.2.1/6.4.3", "CC6.7", "A.8.12"),
    "CWE-1004": ("PCI DSS 6.4.3", "CC6.7", "A.8.12"),
    "CWE-770": ("PCI DSS 1.2", "CC6.6", "A.8.20"),
}

TARGET_KEYS = ("target_url", "target")


def load_doc(path: Path) -> dict:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not doc.get("ok"):
        raise SystemExit(f"{path}: ok=false — not rendered")
    for i, f in enumerate(doc.get("findings", [])):
        for k in ("tool", "title", "severity", "verdict", "verdict_tag", "id"):
            if k not in f:
                raise SystemExit(f"{path}: findings[{i}] without field '{k}' — not a contract findings.json")
    return doc


def validate_findings_strict(docs: list[dict]) -> None:
    """Pre-render strict validation fail-closed — severity/verdict/confidence."""
    for doc_idx, doc in enumerate(docs):
        for i, f in enumerate(doc.get("findings", [])):
            for k in ("tool", "title", "severity", "verdict", "verdict_tag", "id"):
                if k not in f:
                    raise SystemExit(
                        f"pre-render validation: docs[{doc_idx}] findings[{i}] without field '{k}' — fail-closed"
                    )
            sev = f.get("severity")
            if sev not in STRICT_SEVERITIES:
                raise SystemExit(
                    f"pre-render validation: docs[{doc_idx}] findings[{i}] severity invalid '{sev}' — fail-closed"
                )
            verdict = f.get("verdict")
            if verdict not in STRICT_VERDICTS:
                raise SystemExit(
                    f"pre-render validation: docs[{doc_idx}] findings[{i}] verdict invalid '{verdict}' — fail-closed"
                )
            if "confidence" in f:
                try:
                    c = float(f["confidence"])
                    if not (0.0 <= c <= 1.0):
                        raise SystemExit(
                            f"pre-render validation: docs[{doc_idx}] findings[{i}] confidence out of range {c} — fail-closed"
                        )
                except (TypeError, ValueError):
                    raise SystemExit(
                        f"pre-render validation: docs[{doc_idx}] findings[{i}] confidence not numeric '{f.get('confidence')}' — fail-closed"
                    )


def severity_counts(rows: list[dict]) -> list[int]:
    counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for r in rows:
        counts[r.get("severity", "info")] = counts.get(r.get("severity", "info"), 0) + 1
    return [counts[s] for s in ("critical", "high", "medium", "low", "info")]


def precision_per_tool(rows: list[dict], tool_requests: dict | None = None
                       ) -> list[dict]:
    tool_requests = tool_requests or {}
    per: dict[str, dict] = {}
    for r in rows:
        t = per.setdefault(r.get("tool", "?"), {"total": 0, "reportable": 0,
                                               "leads": 0, "rejected": 0})
        t["total"] += 1
        v = r.get("verdict", 0)
        if v == -1:
            t["rejected"] += 1
        elif v >= MIN_REPORT_LEVEL:
            t["reportable"] += 1
        else:
            t["leads"] += 1
    out = []
    for tool, t in sorted(per.items()):
        denom = t["total"] - t["rejected"]
        ratio = f"{100 * t['reportable'] / denom:.0f}%" if denom else "—"
        req = tool_requests.get(tool)
        density = (f"{t['total'] / req:.2f}" if req else "—")
        out.append({"tool": tool, **t, "ratio": ratio,
                    "requests": req if req is not None else "—",
                    "findings_per_request": density})
    return out


def density_metrics(rows: list[dict], requests: int, elapsed_s: float) -> dict:
    """Run density metrics (F18): findings per unit of cost — network requests
    to the target and seconds of run time. None values render as an em-dash."""
    total = len(rows)
    reportable = sum(1 for r in rows if r.get("verdict", 0) >= MIN_REPORT_LEVEL)
    return {
        "total_findings": total,
        "requests": requests,
        "elapsed_s": round(elapsed_s, 2) if elapsed_s else None,
        "findings_per_request": round(total / requests, 2) if requests else None,
        "findings_per_second": round(total / elapsed_s, 2) if elapsed_s else None,
        "reportable_per_request": round(reportable / requests, 3) if requests else None,
        "elapsed_s_display": f"{elapsed_s:.1f}" if elapsed_s else "—",
        "fpr_display": f"{total / requests:.2f}" if requests else "—",
        "fps_display": f"{total / elapsed_s:.2f}" if elapsed_s else "—",
        "rpr_display": f"{reportable / requests:.3f}" if requests else "—",
    }


def retest_delta(old_ids: dict[str, dict], new_ids: dict[str, dict]) -> dict:
    old_set, new_set = set(old_ids), set(new_ids)
    persist = old_set & new_set
    fixed = old_set - new_set
    new = new_set - old_set
    def titles(ids, src):
        return sorted(src[i].get("title", i) for i in ids)
    return {
        "persist": len(persist), "fixed": len(fixed), "new": len(new),
        "fixed_items": titles(fixed, old_ids)[:20],
        "new_items": titles(new, new_ids)[:20],
    }


def row_ids(rows: list[dict]) -> dict[str, dict]:
    out = {}
    for r in rows:
        rid = r.get("id")
        if rid:
            out[rid] = r
    return out


def build_data(docs: list[dict], compare: Path | None, title: str, subtitle: str, date_str: str | None = None, class_history: list[dict] | None = None, egress: dict | None = None, threat_model: dict | None = None) -> dict:
    rows: list[dict] = []
    sources: list[str] = []
    sources_acc: list[dict] = []
    requests = 0
    elapsed_s = 0.0
    tool_requests: dict[str, int] = {}
    for d in docs:
        rows.extend(d.get("findings", []))
        meta = d.get("data", {}) or {}
        sources_acc.extend(meta.get("sources", []) or [])
        src = meta.get("run") or ", ".join(str(s.get("file", "?")) for s in meta.get("sources", [])) or "?"
        sources.append(str(src))
        requests += int(meta.get("requests", 0) or d.get("requests", 0))
        elapsed_s += float(meta.get("elapsed_s", 0) or 0)
        for s in meta.get("sources", []) or []:
            if isinstance(s, dict) and s.get("skill"):
                tool_requests[str(s["skill"])] = (
                    tool_requests.get(str(s["skill"]), 0)
                    + int(s.get("requests", 0) or 0))

    # Categories: from the category field; findings grouped, sorted by severity
    def sort_key(r):
        # ordering: confirmed rows (strong leads first) -> unconfirmed/failed last
        conf = 0 if r.get("status") == "confirmed" else 1
        return (conf, -r.get("verdict", 0),
                SEV_ORDER.get(r.get("severity", "info"), 9), r.get("title", ""))
    rows_sorted = sorted(rows, key=sort_key)
    # the report body = confirmed rows only; unconfirmed rows (network
    # failure / skipped opt-in) go into a separate section at the end —
    # readers do not mix leads with environment failures
    rows_confirmed = [r for r in rows_sorted
                      if r.get("status") == "confirmed"]
    rows_unconfirmed = [r for r in rows_sorted
                        if r.get("status") != "confirmed"]
    cats: dict[str, list[dict]] = {}
    for r in rows_confirmed:
        cat = r.get("category") or "OTHER"
        cats.setdefault(cat, []).append(r)
    categories = [{
        "name": c,
        "count": len(fs),
        "findings": [{
            "title": r.get("title", ""),
            "severity": r.get("severity", "info"),
            "verdict_tag": r.get("verdict_tag", ""),
            "verdict": r.get("verdict", 0),
            "description": r.get("description", ""),
            "recommendation": r.get("recommendation", ""),
            "target": (r.get("target_url") or r.get("target") or "—"),
            "evidence_kind": r.get("evidence_kind", "—"),
            "cwe": r.get("cwe"),
            "safety_class": r.get("safety_class", "—"),
            "confidence": r.get("confidence", 0.5),
            "id": r.get("id", ""),
            "family_quorum": r.get("family_quorum"),
            "family_sources": r.get("family_sources") or [],
            **plain_fields(r),
            # [F75 STEP N] leads (NEEDS CHECKING) always carry 3 specific
            # manual verification steps; proven/clean = empty
            "manual_steps": manual_verification(r),
        } for r in fs],
    } for c, fs in cats.items()]
    unconfirmed = [{
        "title": r.get("title", ""),
        "description": r.get("description", ""),
        "tool": r.get("tool", "—"),
        "verdict_tag": r.get("verdict_tag", ""),
        **plain_fields(r),
    } for r in rows_unconfirmed]

    # [F42] plain-language bucket counts + guide + bottom line
    plain_counts = {b["key"]: 0 for b in PLAIN_GUIDE}
    for r in rows:
        plain_counts[plain_status(r)] += 1
    plain_guide = [{**b, "count": plain_counts[b["key"]]}
                   for b in PLAIN_GUIDE]

    reportable_count = sum(1 for r in rows if r.get("verdict", 0) >= MIN_REPORT_LEVEL)
    rejected_count = sum(1 for r in rows if r.get("verdict", 0) == -1)
    lead_count = len(rows) - reportable_count - rejected_count

    # effective coverage: skills run (meta.sources) vs skills whose
    # rows are ALL unconfirmed (network failure/opt-in) — readers
    # immediately see how wide this run's coverage is
    attempted = {str(s.get("skill")) for s in sources_acc
                 if s.get("skill")}
    tools_seen: dict[str, bool] = {}
    for r in rows:
        tool = str(r.get("tool"))
        tools_seen[tool] = (tools_seen.get(tool, False)
                            or r.get("status") == "confirmed")
    failed_tools = sorted(t for t, has_ok in tools_seen.items()
                          if not has_ok)
    coverage = {
        "attempted": len(attempted),
        "clean": len(attempted - set(failed_tools)),
        "failed_tools": failed_tools,
        "note": (f"{len(attempted - set(failed_tools))}/{len(attempted)} "
                 "skills finished clean" if attempted else ""),
    }

    # verdict table + top-3 leads for the executive summary
    verdict_counts = {
        "l2plus": sum(1 for r in rows if r.get("verdict", 0) >= 2),
        "l1": sum(1 for r in rows if r.get("verdict", 0) == 1),
        "l0": sum(1 for r in rows if r.get("verdict", 0) == 0),
        "rejected": rejected_count,
    }
    lead_candidates = sorted(
        (r for r in rows if r.get("status") == "confirmed"
         and r.get("verdict", 0) >= 1),
        key=lambda r: (-r.get("verdict", 0),
                       SEV_ORDER.get(r.get("severity", "info"), 9),
                       r.get("title", "")))
    top_leads = [{
        "title": r.get("title", ""),
        "why": (r.get("description") or "")[:200],
        "verdict_tag": r.get("verdict_tag", ""),
    } for r in lead_candidates[:3]]

    targets = sorted({str(r.get("target_url") or r.get("target")
                    or f"self-check ({r.get('tool', '?')})") for r in rows})[:8]

    compliance = sorted({r["cwe"]: True for r in rows if r.get("cwe")})
    compliance_rows = [
        {"cwe": cwe, "pci": v[0], "soc2": v[1], "iso": v[2]}
        for cwe, v in COMPLIANCE_MAP.items() if cwe in compliance
    ]

    delta = None
    if compare is not None:
        old_doc = load_doc(compare)
        delta = retest_delta(row_ids(old_doc.get("findings", [])), row_ids(rows))

    n_l3plus = reportable_count
    fq_count = sum(1 for r in rows if r.get("family_quorum"))
    fq_note = ""
    if fq_count:
        fq_note = (f" {fq_count} findings are confirmed across "
                   "3 header-family tools (FAO family quorum).")
    summary = (
        f"This document summarises {len(rows)} findings from the contract data "
        f"findings.json. {n_l3plus} findings are at the reportable level "
        f"(L3+), {lead_count} are leads (not yet proven), and "
        f"{rejected_count} were rejected. Per the verdict ladder discipline, "
        "only L3+ findings are presented as claims; leads are reported "
        "as pointers with their raw evidence, not as "
        "proven vulnerabilities." + fq_note
    )
    return {
        "title": title,
        "subtitle": subtitle,
        "date": date_str if date_str is not None else time.strftime("%d %B %Y"),
        "targets": targets or ["—"],
        "sources": sources or ["?"],
        "total_findings": len(rows),
        "reportable_count": reportable_count,
        "lead_count": lead_count,
        "rejected_count": rejected_count,
        "requests": requests,
        "density": density_metrics(rows, requests, elapsed_s),
        "by_severity": severity_counts(rows),
        "verdict_counts": verdict_counts,
        "plain_counts": plain_counts,
        "plain_guide": plain_guide,
        "bottom_line": plain_bottom_line(plain_counts),
        "top_leads": top_leads,
        "coverage": coverage,
        "egress": egress,
        "threat_model": (
            {"title": threat_model.get("title", ""),
             "sections": threat_model.get("sections", []),
             "path": threat_model.get("path", ""),
             "sha256": threat_model.get("sha256", "")}
            if threat_model and not threat_model.get("rejected") else None),
        "executive_summary": summary,
        "ladder": LADDER,
        "categories": categories,
        "unconfirmed": unconfirmed,
        "precision": precision_per_tool(rows, tool_requests),
        "compliance": compliance_rows or [{"cwe": "—", "pci": "—", "soc2": "—", "iso": "—"}],
        "delta": delta,
        "class_history": class_history or [],
        "watermark": "LOCAL-ONLY",
    }


def sha256_file(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--findings", action="append", required=True,
                    help="findings.json file; repeatable")
    ap.add_argument("--egress", default=None,
                    help="state JSON from tools/egress_preflight.py — "
                         "egress path health is shown in the summary")
    ap.add_argument("--compare", default=None,
                    help="findings.json of a previous run (retest delta)")
    ap.add_argument("--threat-model", default=None,
                    help="program threat_model.md (optional) — operator triage "
                         "context rendered in the report")
    ap.add_argument("--out", required=True)
    ap.add_argument("--title", default="Security Assessment Report")
    ap.add_argument("--subtitle", default="Evidence-based categorical summary (verdict ladder)")
    ap.add_argument("--date", default=None, help="date for determinism (default: today; use YYYY-MM-DD or a free string)")
    ap.add_argument("--learning", action="append", default=None,
                    help="outcomes file for the class history table (default: "
                         f"{triage_advisor.DEFAULT_LEARNING} when present)")
    ap.add_argument("--no-learning", action="store_true",
                    help="disable the learning loop integration")
    args = ap.parse_args()

    if not TYPST:
        raise SystemExit("typst not found — set SECAI_TYPST, "
                         "put the binary in tools/bin/, or PATH")

    docs = [load_doc(Path(p)) for p in args.findings]
    for doc in docs:
        for i,f in enumerate(doc.get("findings",[])):
            if f.get("severity") not in ("critical","high","medium","low","info"):
                raise SystemExit(f"report fail-closed: invalid severity at findings[{i}]")
            if f.get("verdict") not in (-1,0,1,2,3,4,5):
                raise SystemExit(f"report fail-closed: invalid verdict at findings[{i}]")
            if not (0.0 <= float(f.get("confidence",0.5)) <= 1.0):
                raise SystemExit(f"report fail-closed: confidence out of range at {i}")
    validate_findings_strict(docs)
    compare = Path(args.compare) if args.compare else None
    # F24 learning loop: class history table from outcomes (read-only).
    class_history: list[dict] = []
    if not args.no_learning:
        if args.learning:
            lpaths = [Path(p) for p in args.learning]
        else:
            default = triage_advisor.DEFAULT_LEARNING
            lpaths = [default] if default.exists() else []
        outcomes, _ = triage_advisor.load_outcomes(lpaths)
        class_history = triage_advisor.class_history_rows(outcomes)
    egress_state = None
    if args.egress:
        _ep = Path(args.egress)
        if _ep.exists():
            egress_state = json.loads(_ep.read_text(encoding="utf-8"))
        else:
            print(f"warning: egress state does not exist: {_ep}",
                  file=sys.stderr)
    # [F74] program threat model (optional — oss-scanner research): operator
    # triage context in the report; the verdict ladder does NOT change.
    tm_meta = None
    if args.threat_model:
        tm_meta = threat_model.load_path(args.threat_model)
        if tm_meta is None:
            print(f"warning: threat model does not exist: {args.threat_model}",
                  file=sys.stderr)
        elif tm_meta.get("rejected"):
            print(f"warning: threat model rejected: {tm_meta['rejected']}",
                  file=sys.stderr)
            tm_meta = None
    data = build_data(docs, compare, args.title, args.subtitle,
                      date_str=args.date, egress=egress_state, class_history=class_history,
                      threat_model=tm_meta)

    build_dir = Path(tempfile.mkdtemp(prefix="secai-report_"))
    try:
        (build_dir / "report.typ").write_text(
            TEMPLATE.read_text(encoding="utf-8"), encoding="utf-8")
        (build_dir / "data.json").write_text(
            json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        t0 = time.perf_counter()
        r = subprocess.run(
            [str(TYPST), "compile", "report.typ", "report.pdf"],
            cwd=build_dir, capture_output=True, text=True, timeout=120)
        render_s = time.perf_counter() - t0
        if r.returncode != 0:
            sys.stderr.write(r.stdout[-3000:] + r.stderr[-3000:])
            raise SystemExit(f"typst compile failed (exit {r.returncode})")
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(build_dir / "report.pdf", out)
    finally:
        shutil.rmtree(build_dir, ignore_errors=True)

    # Deterministic: normalise CreationDate/ModDate + the XMP stream so the hash is stable
    # Typst always writes the compile time -> the hash changes every second. We pin it.
    try:
        import fitz as _fitz2
        import re as _re2
        d2 = _fitz2.open(str(out))
        fixed = "D:20200101000000+07'00'"
        meta = d2.metadata
        meta["creationDate"] = fixed
        meta["modDate"] = fixed
        d2.set_metadata(meta)
        tmp_pdf = str(out) + ".tmp"
        d2.save(tmp_pdf, garbage=4, deflate=True)
        d2.close()
        Path(tmp_pdf).replace(out)
        # Layer 2: normalise XMP + the trailer ID via bytes so the hash is deterministic
        raw = Path(out).read_bytes()
        raw = _re2.sub(rb"<xmp:CreateDate>.*?</xmp:CreateDate>", b"<xmp:CreateDate>2020-01-01T00:00:00+07:00</xmp:CreateDate>", raw)
        raw = _re2.sub(rb"<xmp:ModifyDate>.*?</xmp:ModifyDate>", b"<xmp:ModifyDate>2020-01-01T00:00:00+07:00</xmp:ModifyDate>", raw)
        raw = _re2.sub(rb"<xmpMM:InstanceID>.*?</xmpMM:InstanceID>", b"<xmpMM:InstanceID>fixed-instance-id</xmpMM:InstanceID>", raw)
        raw = _re2.sub(rb"<xmpMM:DocumentID>.*?</xmpMM:DocumentID>", b"<xmpMM:DocumentID>fixed-document-id</xmpMM:DocumentID>", raw)
        # Trailer ID: /ID[(base64)<hex>] -> deterministic
        raw = _re2.sub(rb"/ID\[\(.*?\)<.*?>\]", b"/ID[(fixed-trailer-id)<00000000000000000000000000000000>]", raw)
        Path(out).write_bytes(raw)
    except Exception:
        pass

    # Validate the result with pymupdf: required content must be on some page
    import fitz
    doc = fitz.open(str(out))
    pages = doc.page_count
    all_text = "\n".join(doc[i].get_text() for i in range(pages))
    title_probe = data["title"]
    doc.close()
    ok_text = ("Methodology" in all_text and "Verdict" in all_text
               and "How to read" in all_text and "PROVEN" in all_text
               and title_probe in all_text)
    if not ok_text or pages < 1:
        raise SystemExit("PDF produced but its content does not match — fail-closed")

    print(json.dumps({
        "ok": True, "out": str(out), "pages": pages,
        "render_s": round(render_s, 3),
        "pdf_bytes": out.stat().st_size,
        "sha256": sha256_file(out)[:16],
        "total_findings": data["total_findings"],
        "reportable": data["reportable_count"],
        "delta": bool(data["delta"]),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
