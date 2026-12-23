"""[F17] Novelty & duplicate-risk classifier — lessons from field triage.

Out of 5 field reports: 2 were rejected as DUPLICATES (email-posture + wp-user-
enumeration). This function scores the duplicate risk BEFORE a report is sent:

  HIGH risk   : "widely-known" class findings (email-posture, wp-user-enum,
                  security-header, tls-posture) on large/well-known domains —
                  other reporters have almost certainly reported it first.
  MEDIUM risk : behavioural classes on application subdomains (rate-limit,
                  debug-page) — a duplicate is likely if the application is popular.
  LOW risk    : findings with specific evidence (chains, specific IDOR,
                  rare endpoints) — highest novelty value.

Optional check source: the Open Bug Bounty archive for the domain (1 GET, read-only).

Usage (used by the report pipeline, not standalone):
  from tools.novelty_check import classify
  flag = classify(finding, domain_tier="major-org")
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

# Finding classes that tend to have been reported by others already (from
# real triage data: 2/5 field reports rejected as duplicates in these classes)
WIDELY_KNOWN_CLASSES = {
    "email-posture", "wp-user-enumeration", "security-header",
    "tls-posture", "email-posture-dns", "posture", "surface",
    "rate-limit-missing (main domain)",
}
TITLE_HINTS_HIGH = (
    "DMARC", "SPF", "security header", "missing security",
    "user enumeration", "REST API user", "directory listing",
    "TLS certificate", "security.txt",
)
TITLE_HINTS_MEDIUM = ("rate limit", "verbose", "debug page", "cookie")


def classify(title: str, finding_class: str | None = None,
             target: str | None = None) -> dict:
    blob = title.lower()
    cls = (finding_class or "").lower()
    if cls in {c.split(" (")[0] for c in WIDELY_KNOWN_CLASSES} or \
       any(h.lower() in blob for h in TITLE_HINTS_HIGH):
        level = "HIGH"
    elif any(h in blob for h in TITLE_HINTS_MEDIUM) or \
            cls.startswith(("rate-limit", "debug-page")):
        level = "MEDIUM"
    else:
        level = "LOW"
    advice = {
        "HIGH": "CHECK FIRST: a similar report almost certainly exists already "
                "(triage data: 2/5 rejected as duplicates in this class). "
                "Ask the program for its known list / check the OBB archive; "
                "do not send it as the main report.",
        "MEDIUM": "Strengthen with specific evidence + measured impact "
                  "before sending.",
        "LOW": "High novelty value — send with complete evidence.",
    }[level]
    return {"duplicate_risk": level, "advice": advice}


def check_obb_archive(domain: str, timeout: float = 15.0) -> dict:
    """Check the Open Bug Bounty archive for the domain (1 GET, read-only).
    Returns the number of open-report indications; errors fail-closed."""
    url = f"https://www.openbugbounty.org/search/?search={domain}&type=host"
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "secai-audit/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(64_000).decode("utf-8", errors="replace")
        # count indications of report entries for that domain in the search results
        count = body.lower().count(f"{domain.lower()}")
        return {"checked": True, "mentions": count,
                "note": "Mentions indication in the OBB archive — verify manually"}
    except Exception as exc:
        return {"checked": False, "error": f"{type(exc).__name__}: {exc}"}


def stamp_report_findings(findings: list[dict],
                          domain_tier: str = "major-org") -> list[dict]:
    """Tag each report finding with a duplicate risk + send order
    (low risk first). Does NOT change the verdict — metadata only."""
    ranked = []
    for f in findings:
        flag = classify(f.get("title", ""), f.get("finding_class"),
                        f.get("target_url"))
        f = dict(f)
        f["novelty"] = flag
        ranked.append(f)
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    ranked.sort(key=lambda f: order[f["novelty"]["duplicate_risk"]])
    return ranked
