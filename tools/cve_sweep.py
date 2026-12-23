"""[CONTRIB] CVE sweep — a contribution intake pipeline from the NVD 2.0 API.

One command that sweeps new CVEs within a time window and triages
candidates WORTH CONTRIBUTING (detection templates / advisory corrections):
network-reachable (AV:N), score >= threshold, has an EN description, and
flagged with signals already proven in the field:
  - has_patch   : there are upstream commit/release/advisory references
  - auth_free   : CVSS vector PR:N (no privileges) and the description does not
                  mention authentication
  - denied      : categories repeatedly rejected by maintainers
                  (DoS, library XSS, RCE, etc.) — skipped, not worked on

Flags are HEURISTICS from public data (CVSS vector + description + refs) —
candidates still require manual research + an anti-dup check before work
(`tools/antidup_check.py`). Not a replacement for intel_sync: this is intake for
the operator contribution pipeline, not a detection coverage sync.

Usage:
  python tools/cve_sweep.py                          # last 24 hours
  python tools/cve_sweep.py --since 2026-11-06T17:10:00
  python tools/cve_sweep.py --keyword wordpress      # keywordSearch NVD
  python tools/cve_sweep.py --state sweep-state.txt --out candidates.json

State (`--state`, one CVE ID per line) makes repeated sweeps
incremental: already recorded IDs are skipped, new IDs are appended BEFORE
analysis (do not lose new IDs when a session drops).

NVD gotchas already wrapped here:
  - dates MUST carry a zone offset (`+00:00`) and be URL-encoded — plain
    dates produce a misleading 404;
  - without an API key, NVD rate-limits requests — pagination sleeps,
    429/403 are retried with backoff, not treated as failures.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 200
MAX_PAGES_DEFAULT = 40
RETRY_DELAYS = (10.0, 20.0, 40.0)

# Category patterns repeatedly rejected by template/advisory maintainers
# (diverted to "skip and record", not worked on).
DENIED_PATTERNS: tuple[tuple[str, str], ...] = tuple(
    (re.compile(pat, re.IGNORECASE), label)
    for pat, label in (
        (r"\bcross[- ]site scripting\b|\bxss\b", "xss"),
        (r"\bsql(?:i| injection)\b", "sqli"),
        (r"\bremote code execution\b|\brce\b", "rce"),
        (r"\barbitrary file (?:upload|write)\b|\bfile upload\b", "upload"),
        (r"\bdeserializ", "deserialization"),
        (r"\bdenial of service\b|\bdo?s\b|\bresource consumption\b"
         r"|\bhang(?:s|ing)?\b",
         "dos"),
        (r"\bcommand injection\b", "command-injection"),
        (r"\bsandbox escape\b|\bprototype pollution\b", "client-lib"),
    )
)

# Description signals that exploitation needs privileges/a session.
AUTH_REQUIRED_PATTERNS = (
    re.compile(r"\bauthenticat", re.IGNORECASE),
    re.compile(r"\blogged[- ]?in\b|\bprivileged user\b|\badmin(?:istrator)?\b",
               re.IGNORECASE),
    re.compile(r"\bwith a valid (?:session|token|csrf)\b", re.IGNORECASE),
)

# References indicating a verifiable patch/fix history
# (minimum requirement: do not work on it without a patched release).
PATCH_REF_PATTERNS = (
    re.compile(r"/commit/", re.IGNORECASE),
    re.compile(r"/releases/tag/", re.IGNORECASE),
    re.compile(r"security/advisories", re.IGNORECASE),
    re.compile(r"/pull/\d+", re.IGNORECASE),
)

_USER_AGENT = "secai-cve-sweep/1.0"


def iso_utc(dt: datetime) -> str:
    """ISO-8601 UTC with an explicit offset — an NVD API requirement."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def parse_since(value: str) -> datetime:
    """Parse the --since argument (ISO, may omit the offset -> treated as UTC)."""
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def build_params(start: datetime, end: datetime,
                 keyword: str | None = None) -> dict[str, str]:
    """NVD query parameters with offset and encoded dates.

    Pure: returns a dict; URL encoding is done by fetch_nvd (urllib.parse
    urlencode on the caller side stays safe because the values already carry
    an explicit offset).
    """
    params = {
        "pubStartDate": iso_utc(start),
        "pubEndDate": iso_utc(end),
        "resultsPerPage": str(RESULTS_PER_PAGE),
    }
    if keyword:
        params["keywordSearch"] = keyword
    return params


def extract_cvss(cve: dict) -> tuple[float | None, str]:
    """Take (score, vector) from the CVSS metrics with priority v4.0 → v2.0."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30",
                "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData") or {}
            score = data.get("baseScore")
            vector = data.get("vectorString") or ""
            if score is not None:
                return float(score), vector
    return None, ""


def classify(cve: dict, score: float, vector: str) -> dict:
    """Heuristic contribution-worthiness flags from public data.

    Return dict flag: has_patch, auth_free, denied, denied_reason.
    Pure — does not call the network.
    """
    desc = next((d["value"] for d in cve.get("descriptions", [])
                 if d.get("lang") == "en"), "")
    refs = [r.get("url", "") for r in cve.get("references", [])]
    has_patch = any(p.search(u) for u in refs for p in PATCH_REF_PATTERNS)

    privileged_vector = "PR:L" in vector or "PR:H" in vector
    auth_by_desc = any(p.search(desc) for p in AUTH_REQUIRED_PATTERNS)
    auth_free = ("AV:N" in vector and not privileged_vector
                 and not auth_by_desc)

    denied, denied_reason = False, ""
    for pat, label in DENIED_PATTERNS:
        if pat.search(desc):
            denied, denied_reason = True, label
            break

    return {
        "has_patch": has_patch,
        "auth_free": auth_free,
        "denied": denied,
        "denied_reason": denied_reason,
    }


def filter_candidates(cves: list[dict], min_score: float,
                      seen: set[str]) -> tuple[list[dict], int]:
    """Triage a raw CVE list -> candidates sorted by descending score.

    Returns (candidates, new_count). Candidate = score >= min_score, AV:N,
    has an EN description, not yet in `seen`, and not flagged denied.
    `auth_free` does NOT filter (flag only) — some patterns that
    maintainers accept still involve sessions/CSRF; that signal is reported,
    the decision is the operator's.
    """
    candidates: list[dict] = []
    new_count = 0
    for cve in cves:
        cid = cve.get("id", "")
        if not cid or cid in seen:
            continue
        new_count += 1
        score, vector = extract_cvss(cve)
        if score is None or score < min_score:
            continue
        if "AV:N" not in vector:
            continue
        desc = next((d["value"] for d in cve.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        if not desc:
            continue
        flags = classify(cve, score, vector)
        if flags["denied"]:
            continue
        candidates.append({
            "id": cid,
            "score": score,
            "vector": vector,
            "description": desc,
            "references": [r.get("url", "") for r in
                           cve.get("references", [])],
            "flags": flags,
        })
    candidates.sort(key=lambda c: (-c["score"], c["id"]))
    return candidates, new_count


def load_state(path: Path) -> set[str]:
    """Read the seen state (one CVE ID per line); missing file = empty."""
    if not path.exists():
        return set()
    return {line.strip() for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()}


def update_state(path: Path, ids: list[str]) -> None:
    """Append new IDs to the state — called BEFORE detailed analysis."""
    if not ids:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for cid in sorted(ids):
            fh.write(cid + "\n")


def fetch_nvd(params: dict[str, str],
              max_pages: int = MAX_PAGES_DEFAULT) -> list[dict]:
    """Full fetch of one NVD window with pagination + retry backoff.

    Fail-closed: if one page fails permanently, the exception propagates —
    do NOT continue with half a window of data (it could look like
    'no new CVEs' when only the network dropped).
    """
    fetched: list[dict] = []
    start_index = 0
    for _ in range(max_pages):
        page_params = dict(params)
        page_params["startIndex"] = str(start_index)
        url = NVD_URL + "?" + urllib.parse.urlencode(page_params)
        data = _fetch_json(url)
        # each item = {"cve": {...}} — take the CVE object, not the wrapper
        fetched.extend(item["cve"] for item in data.get("vulnerabilities", [])
                       if isinstance(item, dict) and item.get("cve"))
        total = int(data.get("totalResults", 0))
        start_index += int(data.get("resultsPerPage", 0))
        if total == 0 or start_index >= total:
            break
        time.sleep(7.0)
    return fetched


def _fetch_json(url: str) -> dict:
    """GET JSON with retry backoff for 403/429 (NVD rate limit)."""
    last_err: Exception | None = None
    for delay in (0.0,) + RETRY_DELAYS:
        if delay:
            time.sleep(delay)
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": _USER_AGENT,
                "Accept": "application/json",
            })
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code not in (403, 429, 503):
                raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
    raise RuntimeError(f"NVD fetch failed permanently after retries: {last_err}")


def run(start: datetime, keyword: str | None, min_score: float,
        state_path: Path, out_path: Path | None,
        max_pages: int) -> dict:
    """Main flow: sweep -> state append -> triage -> report."""
    end = datetime.now(timezone.utc)
    params = build_params(start, end, keyword)
    raw = fetch_nvd(params, max_pages=max_pages)

    # Append ALL new IDs to the state before analysis — a dropped session must not
    # cause this window to be swept again from scratch tomorrow. But triage
    # uses the seen snapshot BEFORE the append (today's new IDs must still
    # pass triage, not be discarded because they were just recorded).
    seen_before = load_state(state_path)
    new_ids = [c["id"] for c in raw if c.get("id") and c["id"] not in seen_before]
    update_state(state_path, new_ids)

    candidates, new_count = filter_candidates(raw, min_score, seen_before)

    report = {
        "generated_at": iso_utc(end),
        "window": {"start": params["pubStartDate"],
                   "end": params["pubEndDate"],
                   "keyword": keyword},
        "total_fetched": len(raw),
        "new_ids": new_count,
        "candidates": candidates,
        "notes": [
            "flags are public heuristics — manual research + "
            "tools/antidup_check.py are required before working on a candidate",
        ],
    }
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sweep + triage of new CVEs from NVD 2.0 for the "
                    "contribution pipeline (templates/advisories).")
    parser.add_argument(
        "--since", default=None,
        help="ISO-8601 window start (default: the last state, or 24 hours)")
    parser.add_argument("--keyword", default=None,
                        help="NVD keywordSearch, e.g. wordpress")
    parser.add_argument("--min-score", type=float, default=5.0,
                        help="CVSS threshold (default 5.0)")
    parser.add_argument("--state", default="cve-sweep-state.txt",
                        help="file state seen (default cve-sweep-state.txt)")
    parser.add_argument("--out", default=None,
                        help="write the JSON report to this file")
    parser.add_argument("--max-pages", type=int,
                        default=MAX_PAGES_DEFAULT,
                        help="maximum pages (safety, default 40)")
    args = parser.parse_args(argv)

    state_path = Path(args.state)
    if args.since:
        start = parse_since(args.since)
    elif state_path.exists() and state_path.stat().st_size:
        # Continue from the end of the state: 30 minutes before the state file was last
        # modified (safe against sweeps cut off mid-window).
        start = (datetime.fromtimestamp(state_path.stat().st_mtime,
                                        tz=timezone.utc)
                 - timedelta(minutes=30))
    else:
        start = datetime.now(timezone.utc) - timedelta(hours=24)

    report = run(start, args.keyword, args.min_score, state_path,
                 Path(args.out) if args.out else None, args.max_pages)

    print(f"window  : {report['window']['start']} -> "
          f"{report['window']['end']}")
    print(f"fetched : {report['total_fetched']} "
          f"({report['new_ids']} new IDs into the state)")
    print(f"candidates: {len(report['candidates'])} (score >= "
          f"{args.min_score}, AV:N, no denied categories)")
    for c in report["candidates"]:
        flags = c["flags"]
        marks = []
        if flags["has_patch"]:
            marks.append("patch")
        if not flags["auth_free"]:
            marks.append("auth?")
        print(f"  {c['id']:<18} {c['score']:<4} "
              f"{'[' + ','.join(marks) + ']' if marks else '[?]'} "
              f"{c['description'][:90]}")
    if args.out:
        print(f"report  : {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
