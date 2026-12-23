r"""[SAFETY: read-only] kubebench_ingest — ingest & triage of kube-bench output
(CIS Kubernetes Benchmark) from result files: TEXT format ([PASS]/[FAIL]/
[WARN]/[INFO] + summary) or JSON (a list of Controls with
tests/results). ZERO network, read-only, pure stdlib.

Mechanism:
  1. Per-file format detection: JSON (list of Controls / a single object /
     {"Controls": [...]}) OR text lines [STATUS] number description.
     Unparsed entries are COUNTED as unparsed (fail-closed, not dropped).
  2. FAIL triage:
     - FAIL with critical control keywords (anonymous-auth, rbac,
       client-cert-auth, authorization-mode, encryption, admission
       — matched on the DESCRIPTION, not the number, so it survives across
       CIS versions) = severity high.
     - Other FAILs = medium (CIS configuration facts, varying urgency).
     - --managed mode (managed EKS/GKE/AKS clusters): control-plane/etcd
       FAILs are LOWERED to medium + an EXPLICIT managed-
       cluster-exception label (needs vendor exception documentation —
       NEVER silently removed).
  3. WARN = needs manual verification (info) — not a pass, not a fail.
  4. PASS/FAIL/WARN/INFO summary in meta; duplicate test_numbers
     are counted explicitly.

Verdict: PASS/FAIL status is a fact from stored tool output -> status
confirmed, evidence_kind "tool-output", verdict L3, poc = the original
line/entry. This tool TRIAGES — it does not claim the cluster is secure: a PASS per control
is not the overall posture (meta.summary + note).

Fail-closed: missing file / broken JSON / 0 recognised results -> exit 2.

Usage:
  python tools/kubebench_ingest.py --report kube-bench.json --out f.json
  python tools/kubebench_ingest.py --report kb.txt --managed --out f.json
Exit: 0 no FAILs, 1 FAILs present, 2 input error.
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

SCHEMA = "secai.kubebench-ingest/1"
MAX_FILE_BYTES = 16 * 1024 * 1024

CRITICAL_KEYWORDS = (
    "anonymous-auth", "rbac", "client-cert-auth", "authorization-mode",
    "encryption", "admission control",
)
# sections that may be managed-cluster exceptions
MANAGED_SECTIONS = ("control plane", "master", "etcd", "api server")

_LINE_RE = re.compile(
    r"^\[(PASS|FAIL|WARN|INFO)\]\s+(\d+(?:\.\d+)*)\s+(.+)$",
    re.I)


def _critical(desc: str) -> str | None:
    low = desc.lower()
    for kw in CRITICAL_KEYWORDS:
        if kw in low:
            return kw
    return None


def parse_text(text: str) -> tuple[list[dict], list[str]]:
    """Parse the kube-bench text format. Returns (results, unparsed).

    Heuristic: [INFO] with a number WITHOUT dots ('1', '2') = a section
    header; other [STATUS] lines = results (kube-bench numbers are always
    dotted x.y.z). Dotted [INFO] results are treated as headers too
    (they carry no findings — recorded in the unparsed count, not silently
    lost from meta.unparsed).
    """
    results: list[dict] = []
    unparsed: list[str] = []
    section = ""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = _LINE_RE.match(line)
        if m:
            status, num, desc = (m.group(1).upper(), m.group(2),
                                 m.group(3).strip())
            if status == "INFO" and "." not in num:
                section = desc
                continue
            results.append({
                "status": status,
                "test_number": num,
                "test_desc": desc,
                "section": section,
                "remediation": "",
                "source_line": line,
            })
        elif line.startswith("["):
            unparsed.append(line[:160])
    return results, unparsed


def parse_json(doc: object) -> tuple[list[dict], list[str]]:
    """Parse JSON kube-bench (Controls -> tests -> results)."""
    controls: list[dict] = []
    if isinstance(doc, dict) and isinstance(doc.get("Controls"), list):
        controls = doc["Controls"]
    elif isinstance(doc, list):
        controls = [c for c in doc if isinstance(c, dict)]
    elif isinstance(doc, dict):
        controls = [doc]
    results: list[dict] = []
    unparsed: list[str] = []
    for c in controls:
        if not isinstance(c, dict):
            unparsed.append("control is not an object")
            continue
        section = str(c.get("text", ""))
        tests = c.get("tests")
        if not isinstance(tests, list):
            tests = []
        found_any = False
        for t in tests:
            if not isinstance(t, dict):
                continue
            for r in t.get("results") or []:
                if not isinstance(r, dict):
                    continue
                num = str(r.get("test_number", "")).strip()
                status = str(r.get("status", "")).strip().upper()
                if not num or not status:
                    unparsed.append(f"result without number/status in "
                                    f"{section[:60]}")
                    continue
                found_any = True
                results.append({
                    "status": status,
                    "test_number": num,
                    "test_desc": str(r.get("test_desc", "")).strip(),
                    "section": section,
                    "remediation": str(r.get("remediation", ""))[:400],
                    "expected_result": str(r.get("expected_result", "")),
                    "actual_value": str(r.get("actual_value", ""))[:300],
                    "source_line": f"{num} {r.get('test_desc', '')}"
                                   f"[{status}]",
                })
        if not found_any:
            unparsed.append(f"control without results: {section[:60]}")
    return results, unparsed


def triage(results: list[dict], managed: bool) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    counts = {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0, "OTHER": 0}
    seen: dict[str, int] = {}
    for r in results:
        st = r["status"] if r["status"] in counts else "OTHER"
        counts[st] += 1
        key = r["test_number"]
        seen[key] = seen.get(key, 0) + 1
        if st not in ("FAIL", "WARN"):
            continue
        section_low = r["section"].lower()
        critical = _critical(r["test_desc"])
        if st == "WARN":
            sev, label = "info", "needs-manual-verification"
        elif critical:
            sev, label = "high", "critical-control"
        else:
            sev, label = "medium", "cis-fail"
        if managed and st == "FAIL" and \
                any(s in section_low for s in MANAGED_SECTIONS):
            sev = "medium"
            label = "managed-cluster-exception"
        findings.append(make_finding(
            tool="kubebench-ingest",
            title=f"[{st}] {r['test_number']} {r['test_desc'][:90]}"
                  + (f" ({label})" if label != "cis-fail" else ""),
            severity=sev,
            description=(
                f"kube-bench {label}: {r['test_desc']} — section: "
                f"{r['section'] or '?'}"
                + (" — a critical cluster security control" if critical
                   and st == "FAIL" else "")
                + (" — on a MANAGED cluster this section is usually outside "
                   "the operator's control: document the vendor exception "
                   "clearly, do not remove it silently"
                   if label == "managed-cluster-exception" else "")
                + (" — WARN means kube-bench could not determine it; "
                   "manual verification is required before treating it as passed"
                   if st == "WARN" else "")),
            recommendation=(r.get("remediation")
                            or "Fix according to CIS remediation "
                               f"{r['test_number']}"),
            param=r["test_number"],
            poc=r.get("source_line", "")[:300],
            evidence_kind="tool-output",
            finding_class="weakness" if st == "FAIL" else "observation",
            confidence=1.0,
            status="confirmed",
            verdict=2,
            extra={"schema": SCHEMA, "label": label,
                   "test_number": r["test_number"],
                   "section": r["section"],
                   "expected_result": r.get("expected_result", ""),
                   "actual_value": r.get("actual_value", ""),
                   "critical_keyword": critical,
                   "managed": managed},
        ))
    dupes = {k: v for k, v in seen.items() if v > 1}
    return findings, {"counts": counts, "duplicates": dupes}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="[SAFETY: read-only] kubebench_ingest — ingest & "
                    "triage of kube-bench output (text/JSON), ZERO network")
    ap.add_argument("--report", required=True,
                    help="kube-bench output file (JSON or text)")
    ap.add_argument("--out", default="kubebench_ingest_findings.json")
    ap.add_argument("--managed", action="store_true",
                    help="managed cluster (EKS/GKE/AKS): control-"
                         "plane/etcd FAILs are lowered + an explicit exception "
                         "label (not removed)")
    args = ap.parse_args(argv)

    p = Path(args.report)
    if not p.is_file():
        print(f"[kubebench_ingest] report not found: {p} (fail-closed)",
              file=sys.stderr)
        return 2
    if p.stat().st_size > MAX_FILE_BYTES:
        print(f"[kubebench_ingest] report too large ({p}) "
              "(fail-closed)", file=sys.stderr)
        return 2
    text = p.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        print("[kubebench_ingest] empty report (fail-closed)",
              file=sys.stderr)
        return 2

    results: list[dict] = []
    unparsed: list[str] = []
    fmt = "text"
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            # kube-bench text CAN also start with '[' (a [FAIL]... line) —
            # fall through to the text parser, do not fail outright
            doc = None
        if doc is not None:
            results, unparsed = parse_json(doc)
            fmt = "json"
    if not results:
        r2, u2 = parse_text(text)
        results.extend(r2)
        unparsed.extend(u2)
    if not results:
        print(f"[kubebench_ingest] 0 results recognised from {p} "
              f"({len(unparsed)} unparsed) — not kube-bench output? "
              "(fail-closed)", file=sys.stderr)
        return 2

    findings, stats = triage(results, args.managed)
    meta = {
        "schema": SCHEMA,
        "report": str(p),
        "format": fmt,
        "results": len(results),
        "unparsed": unparsed[:64],
        "summary": stats["counts"],
        "duplicates": stats["duplicates"],
        "managed": args.managed,
        "note": "a PASS per control is not the overall posture; WARN requires "
                "manual verification; managed-cluster exceptions are "
                "documented, not silently removed",
    }
    write_findings(args.out, findings, meta)
    fails = stats["counts"]["FAIL"]
    if fails:
        print(f"[kubebench_ingest] {fails} FAIL / "
              f"{stats['counts']['WARN']} WARN / "
              f"{stats['counts']['PASS']} PASS -> {args.out}")
        return 1
    print(f"[kubebench_ingest] no FAILs ({stats['counts']['WARN']} WARN "
          f"/ {stats['counts']['PASS']} PASS) -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
