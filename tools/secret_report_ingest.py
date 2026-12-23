r"""[INGEST] secret_report_ingest — ingests external secret scanner reports
(gitleaks JSON / trufflehog JSON-JSONL) -> findings.json secai + DIFF
BASELINE: only NEW findings (not in the baseline) count towards the gate.

Source premise extracted (baseline management): legacy repos already
contain thousands of old findings — blocking ALL findings stalls
development; gitleaks uses --baseline-path so only NEW findings
fail CI. Concepts ported: (1) a single ingest entry point across
scanners, (2) stable ids per finding, (3) baseline diff -> a "new
only" gate, (4) baseline triage must be reviewed & reduced on rotation —
the baseline is NOT a permanent allowlist.

Explicit scope split:
  - sarif_ingest      : generic SARIF 2.1.0 (gitleaks can emit
    SARIF — that goes there); this tool serves the NATIVE JSON formats of
    gitleaks + trufflehog and the baseline-diff logic.
  - secret_history_scan / repo-secret-scan : our own git/file
    SCANNERS (they produce findings); this tool INGESTS external scanner
    reports — a different input direction.
  - exploit_ci_gate   : the CI gate of our own repo.

Input -> mechanism -> output:
  - Input : --report FILE[,FILE...] — native gitleaks JSON (an array of
            entries with RuleID/File/StartLine/Secret/Fingerprint) OR
            trufflehog (an array or JSONL with SourceMetadata/Detector/
            Raw/Verified). Format detection PER ENTRY, not per file.
            --baseline FILE — this tool's findings.json output from a previous
            run (finding ids = known).
  - Mechanism: normalisation -> secai contract id (make_finding,
            sha256(tool|title|target|file|param)) -> value redaction
            (4-char prefix + length, NEVER the full value) -> diff
            vs baseline (id) -> gate.
  - Output: findings.json; meta: total/new/known/dedup/rejected +
            per-scanner counts. Findings = status confirmed, verdict
            L2 REPRODUCED (the string is proven to be in the report), severity:
            gitleaks = high (rule-based); trufflehog = critical when
            Verified (the source scanner's live verification), otherwise high.

Fail-closed: unparseable files / no recognised entries at
all -> exit 2; foreign-shaped entries are denied + counted (not
silently); secret values never appear in full in the output.

Usage:
  python tools/secret_report_ingest.py --report gl.json,th.jsonl \
      --baseline baseline.json --out findings.json
Exit: 0 no NEW findings; 1 new findings present (gate failed);
      2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "secai.secret-report-ingest/1"
MAX_FILE_BYTES = 64 * 1024 * 1024

SEVERITY_GITLEAKS = "high"
SEVERITY_TRUFFLEHOG = "high"
SEVERITY_TRUFFLEHOG_VERIFIED = "critical"


def _redact(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return "(empty)"
    if len(v) <= 8:
        return f"{v[:2]}***({len(v)} char)"
    return f"{v[:4]}***({len(v)} char)"


def _norm_path(p: str) -> str:
    return (p or "").replace("\\", "/").strip()


def is_gitleaks_entry(e: dict) -> bool:
    return isinstance(e, dict) and "RuleID" in e and (
        "File" in e or "Secret" in e)


def is_trufflehog_entry(e: dict) -> bool:
    if not isinstance(e, dict):
        return False
    if "DetectorName" in e or "DetectorType" in e:
        return True
    return "SourceMetadata" in e and ("Raw" in e or "RawV3" in e
                                      or "Data" in e)


def norm_gitleaks(e: dict, source_file: str) -> dict | None:
    rule = str(e.get("RuleID") or "gitleaks-rule")
    path = _norm_path(str(e.get("File") or ""))
    line = e.get("StartLine")
    secret = str(e.get("Secret") or "")
    title = f"gitleaks:{rule}"
    desc = (
        f"The gitleaks scanner flagged {rule} in {path}"
        f"{':' + str(line) if line else ''} — value redacted "
        f"({_redact(secret)})."
        + (f" Commit: {e.get('Commit')}" if e.get("Commit") else ""))
    if not path:
        return None
    # param = a NON-secret identity for baseline id stability:
    # the gitleaks fingerprint (commit:file:line:rule-hash, without the value)
    fp = e.get("Fingerprint")
    return {
        "title": title,
        "severity": SEVERITY_GITLEAKS,
        "description": desc,
        "file_path": path,
        "line_start": int(line) if isinstance(line, int) else None,
        "param": str(fp) if fp else None,
        "poc": f"{path}:{line} rule={rule} secret={_redact(secret)}",
        "scanner": "gitleaks",
        "verified": None,
    }


def norm_trufflehog(e: dict, source_file: str) -> dict | None:
    det = str(e.get("DetectorName") or e.get("DetectorType")
              or "trufflehog-detector")
    meta = e.get("SourceMetadata") or {}
    data = (meta.get("Data") or {}) if isinstance(meta, dict) else {}
    path = _norm_path(str(data.get("FilesystemPath")
                          or data.get("file") or ""))
    if not path and e.get("SourceName") == "git":
        repo = str(data.get("repo") or "")
        path = f"git:{repo}" if repo else ""
    if not path:
        path = source_file  # scanner output without a source file path
    raw = str(e.get("Raw") or e.get("RawV3") or e.get("Data") or "")
    verified = bool(e.get("Verified"))
    title = f"trufflehog:{det}" + (" (verified)" if verified else "")
    desc = (
        f"The trufflehog scanner flagged {det} in {path} — value "
        f"redacted ({_redact(raw)}); Verified={verified} "
        f"(the source scanner's own live verification).")
    # param = a NON-secret identity: SourceID when present, otherwise
    # top-level non-secret context (Raw/RawV3/ExtraData
    # excluded) — never put a secret value in param
    sid = e.get("SourceID")
    if sid:
        param = str(sid)
    else:
        ctx = {k: v for k, v in e.items()
               if k not in ("Raw", "RawV3", "ExtraData",
                            "SourceMetadata")
               and isinstance(v, (str, int, float, bool))}
        param = json.dumps(ctx, sort_keys=True, default=str)[:120]
    return {
        "title": title,
        "severity": (SEVERITY_TRUFFLEHOG_VERIFIED if verified
                     else SEVERITY_TRUFFLEHOG),
        "description": desc,
        "file_path": path,
        "line_start": None,
        "param": param or None,
        "poc": f"{path} detector={det} secret={_redact(raw)} "
               f"verified={verified}",
        "scanner": "trufflehog",
        "verified": verified,
    }


def load_reports(paths: list[str]) -> tuple[list[dict], dict]:
    """Read all reports -> normalised entries + meta."""
    entries: list[dict] = []
    meta = {"files": 0, "json_lines": 0, "recognized": 0,
            "rejected": 0, "by_scanner": {}}
    for path in paths:
        raw = Path(path).read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise SystemExit(2)
        text = raw.decode("utf-8", "replace")
        meta["files"] += 1
        candidates: list[dict] = []
        try:
            data = json.loads(text)
            if isinstance(data, list):
                candidates = [c for c in data if isinstance(c, dict)]
            elif isinstance(data, dict):
                # some tools wrap them: {"findings": [...]}
                inner = data.get("findings") or data.get("results")
                if isinstance(inner, list):
                    candidates = [c for c in inner if isinstance(c, dict)]
                else:
                    candidates = [data]
        except ValueError:
            # JSONL: one object per line
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                meta["json_lines"] += 1
                try:
                    c = json.loads(line)
                except ValueError:
                    meta["rejected"] += 1
                    continue
                if isinstance(c, dict):
                    candidates.append(c)
        for c in candidates:
            norm = None
            if is_gitleaks_entry(c):
                norm = norm_gitleaks(c, path)
            elif is_trufflehog_entry(c):
                norm = norm_trufflehog(c, path)
            if norm is None:
                meta["rejected"] += 1
                continue
            meta["recognized"] += 1
            meta["by_scanner"][norm["scanner"]] = \
                meta["by_scanner"].get(norm["scanner"], 0) + 1
            entries.append(norm)
    if meta["recognized"] == 0:
        # not a single entry recognised across all reports = wrongly
        # formatted input (fail-closed), not "clean"
        raise SystemExit(2)
    return entries, meta


def load_baseline_ids(path: str | None) -> set[str]:
    ids: set[str] = set()
    if not path:
        return ids
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    findings = doc.get("findings") if isinstance(doc, dict) else doc
    if isinstance(findings, dict):
        findings = findings.get("findings")
    if not isinstance(findings, list):
        raise SystemExit(2)
    for f in findings:
        if isinstance(f, dict) and isinstance(f.get("id"), str):
            ids.add(f["id"])
    return ids


def build_findings(entries: list[dict],
                   baseline: set[str]) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    seen: set[str] = set()
    new_ids: set[str] = set()
    dedup = 0
    known = 0
    for e in entries:
        f = make_finding(
            tool="secret_report_ingest",
            title=e["title"],
            severity=e["severity"],
            description=e["description"],
            recommendation="Rotate the credential NOW (revoke it at the "
                           "provider, create a new one, put it in a secrets "
                           "manager); clean the git history only "
                           "in coordination with the team (git-filter-repo).",
            file_path=e["file_path"],
            line_start=e.get("line_start"),
            param=e.get("param"),
            status="confirmed",
            evidence_kind="artifact-parse",
            poc=e["poc"],
            confidence=0.85,
            finding_class="exposure",
            extra={"scanner": e["scanner"],
                   "verified": e["verified"]},
        )
        if f["id"] in seen:
            dedup += 1
            continue
        seen.add(f["id"])
        if f["id"] in baseline:
            known += 1
            continue
        new_ids.add(f["id"])
        findings.append(f)
    meta = {
        "schema": SCHEMA,
        "recognized": len(entries),
        "unique": len(seen),
        "dedup": dedup,
        "baseline_known": known,
        "new": len(findings),
        "by_scanner": None,  # filled in by the caller
        "baseline_size": len(baseline),
        "redaction": "values are always redacted (prefix+length) — "
                     "the original report stays stored by the scanner",
        "gate": "exit 1 when there are NEW findings (baseline diff)",
    }
    return findings, meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="ingest gitleaks/trufflehog reports + baseline diff")
    ap.add_argument("--report", required=True,
                    help="comma-separated report files (gitleaks/trufflehog)")
    ap.add_argument("--baseline",
                    help="findings.json of the previous run (id = known)")
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args(argv)

    paths = [p.strip() for p in args.report.split(",") if p.strip()]
    for p in paths:
        if not Path(p).is_file():
            print(f"[secret_report_ingest] file not found: {p}",
                  file=sys.stderr)
            return 2
    if args.baseline and not Path(args.baseline).is_file():
        print(f"[secret_report_ingest] baseline not found: "
              f"{args.baseline}", file=sys.stderr)
        return 2

    try:
        entries, meta = load_reports(paths)
    except SystemExit:
        print("[secret_report_ingest] report could not be parsed OR "
              "0 entries recognised (fail-closed)", file=sys.stderr)
        return 2
    try:
        baseline = load_baseline_ids(args.baseline)
    except SystemExit:
        print("[secret_report_ingest] baseline is not this tool's output "
              "(fail-closed)", file=sys.stderr)
        return 2

    findings, out_meta = build_findings(entries, baseline)
    out_meta["by_scanner"] = meta["by_scanner"]
    out_meta["rejected"] = meta["rejected"]
    out_meta["files"] = meta["files"]
    write_findings(args.out, findings, out_meta)
    if findings:
        print(f"[secret_report_ingest] {len(findings)} NEW findings "
              f"({out_meta['baseline_known']} baseline, "
              f"{out_meta['dedup']} dedup) -> {args.out}")
        return 1
    print(f"[secret_report_ingest] no new findings "
          f"({out_meta['baseline_known']} baseline, "
          f"{out_meta['unique']} unique recognised) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
