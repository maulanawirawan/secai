"""[F69][SAFETY: read-only] kev-gap — community template coverage gaps
against CISA KEV: CVEs exploited in the wild that do NOT yet have a
nuclei template in the local corpus = an upstream contribution backlog
(projectdiscovery/nuclei-templates) for the operator contribution path.

ZERO requests (read-only). Sources:
  - assets/intel/kev.json (from the daily intel_sync)
  - assets/intel/nuclei-templates/ (local corpus, template id = CVE id)

Single-entry contract output: an L0 summary row + priority backlog rows
(L0 inventory, sorted by newest KEV dateAdded, the ransomware flag raises
priority). This is NOT a vulnerability finding — it is a contribution queue.

Usage:
  python tools/kev_gap.py --out findings/kev-gap.json
  python tools/kev_gap.py --top 50
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

KEV_PATH = ROOT / "assets" / "intel" / "kev.json"
CORPUS_DIR = ROOT / "assets" / "intel" / "nuclei-templates"
ID_RE = re.compile(r"^(?:id|cve-id):\s*(CVE-\d{4}-\d{4,7})", re.M)


def load_kev(path: Path) -> tuple[list[dict], str | None]:
    if not path.is_file():
        return [], f"kev.json not found: {path}"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        rows = [v for v in doc.get("vulnerabilities", []) if v.get("cveID")]
        return rows, None
    except Exception as exc:  # noqa: BLE001
        return [], f"kev.json could not be parsed: {exc}"


def corpus_ids(corpus: Path) -> set[str]:
    """Collect CVE ids from all local yaml templates (id: or cve-id:)."""
    ids: set[str] = set()
    if not corpus.is_dir():
        return ids
    for y in corpus.rglob("*.yaml"):
        try:
            text = y.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ids.update(ID_RE.findall(text))
    return ids


def gap_report(kev_rows: list[dict], corpus: Path,
               top: int = 25) -> tuple[list[dict], dict]:
    """Pure: KEV x corpus -> (rows, meta). Fail-closed: missing corpus =
    an audit row, not an empty claim."""
    rows: list[dict] = []
    ids = corpus_ids(corpus)
    if not ids:
        rows.append(make_finding(
            tool="kev-gap",
            title="nuclei-templates corpus not available — gap skipped",
            severity="medium",
            description="The local template corpus is empty/missing — "
                        "the gap calculation must not claim anything "
                        "(fail-closed).",
            recommendation="python tools/intel_sync.py "
                           "--components nuclei-templates",
            target_url="intel:nuclei-templates",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "KEV-GAP", "safety_class": "read-only",
                   "corpus_missing": True}))
        return rows, {"kev_entries": len(kev_rows), "backlog": 0}

    missing = [v for v in kev_rows if v["cveID"] not in ids]
    prio = sorted(
        missing,
        key=lambda v: (v.get("knownRansomwareCampaignUse") == "Known",
                       v.get("dateAdded", "")),
        reverse=True)
    backlog = prio[:max(0, top)]
    rows.append(make_finding(
        tool="kev-gap",
        title=f"Upstream contribution backlog: {len(missing)} KEV CVEs "
              f"without a community template yet",
        severity="info",
        description=f"Of {len(kev_rows)} CISA KEV entries, {len(missing)} "
                    "have no nuclei template in the local corpus yet — "
                    "a legitimate PR backlog for projectdiscovery/nuclei-templates "
                    "(operator contribution path). Priority: newest "
                    "dateAdded + ransomware flag.",
        recommendation="Write a detection (not exploitation) template per "
                       "CVE, validate with `nuclei -validate`, check for duplicate "
                       "upstream PRs, then open a PR.",
        target_url="https://github.com/projectdiscovery/nuclei-templates",
        evidence_kind="file-manifest", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=0,
        extra={"category": "KEV-GAP", "safety_class": "read-only",
               "kev_entries": len(kev_rows), "with_template": len(kev_rows)
               - len(missing), "backlog": len(missing),
               "prioritized": len(backlog)}))
    for v in backlog:
        rows.append(make_finding(
            tool="kev-gap",
            title=f"KEV-GAP: {v['cveID']} — {v.get('product', '?')}",
            severity="info",
            description=(f"{v.get('vendorProject', '?')} "
                         f"{v.get('product', '?')} — "
                         f"{v.get('vulnerabilityName', '')[:120]}. "
                         "Exploited in the wild (CISA KEV, added "
                         f"{v.get('dateAdded', '?')}) but there is no "
                         "community template."),
            recommendation="Write a detection template + upstream PR "
                           "(first check there is no duplicate PR).",
            cwe=(v.get("cwes") or [None])[0],
            target_url="https://nvd.nist.gov/vuln/detail/" + v["cveID"],
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "KEV-GAP", "safety_class": "read-only",
                   "cve": v["cveID"],
                   "vendor": v.get("vendorProject"),
                   "product": v.get("product"),
                   "date_added": v.get("dateAdded"),
                   "ransomware": v.get("knownRansomwareCampaignUse")
                   == "Known"}))
    meta = {"kev_entries": len(kev_rows),
            "with_template": len(kev_rows) - len(missing),
            "backlog": len(missing), "prioritized": len(backlog),
            "safety_class": "read-only", "requests": 0}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="findings/kev-gap.json")
    ap.add_argument("--kev", default=str(KEV_PATH))
    ap.add_argument("--corpus", default=str(CORPUS_DIR))
    ap.add_argument("--top", type=int, default=25)
    args = ap.parse_args()

    kev_rows, err = load_kev(Path(args.kev))
    if err:
        rows = [make_finding(
            tool="kev-gap", title=f"KEV not available — {err}",
            severity="medium",
            description="The local KEV feed cannot be read; the gap must "
                        "not be computed from empty data (fail-closed).",
            recommendation="python tools/intel_sync.py --components kev",
            target_url="intel:kev",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "KEV-GAP", "safety_class": "read-only",
                   "kev_missing": True})]
        write_findings(args.out, rows, {"run": "kev-gap",
                                        "safety_class": "read-only",
                                        "requests": 0,
                                        "kev_missing": True})
        print(f"kev-gap: KEV not available -> {args.out}")
        return 0
    rows, meta = gap_report(kev_rows, Path(args.corpus), top=args.top)
    write_findings(args.out, rows, {**meta, "run": "kev-gap"})
    print(f"kev-gap: backlog={meta['backlog']} "
          f"(prioritized={meta['prioritized']}) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
