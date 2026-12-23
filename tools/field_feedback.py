"""[F13] Field feedback loop — valid field findings flow into the product.

Concept: an assessment is not a one-off. Every run leaves findings behind;
this loop reads the run HISTORY (many findings.json files) and emits
"tuning entries":
  - STABLE CONFIRMED : same id, verdict >= L3 in >= 2 runs -> confirmed valid
    pattern; candidate for a test fixture / skill KB.
  - FP CANDIDATE     : previously L3+ then gone/downgraded in the latest run ->
    false-positive candidate; MUST become a regression test (Fp-suite).
  - NEW              : only appears in the latest run -> needs manual review.
All output is still a single-entry findings.json (category=LEARNING) —
this loop can also be scheduled through the worker.

Usage:
  python tools/field_feedback.py --runs findings/run-a findings/run-b \
      --out findings/learning/tuning.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402


def load_runs(runs: list[str]) -> list[dict]:
    """Read findings.json from each run dir (sorted by mtime)."""
    docs = []
    for r in runs:
        p = Path(r)
        f = p / "findings.json" if p.is_dir() else p
        if not f.exists():
            print(f"SKIP (missing): {f}", file=sys.stderr)
            continue
        doc = json.loads(f.read_text(encoding="utf-8"))
        if not doc.get("ok"):
            continue
        docs.append({"path": str(f), "findings": doc.get("findings", [])})
    return docs


def analyze(docs: list[dict]) -> tuple[list[dict], dict]:
    """Correlate findings across runs by id."""
    history: dict[str, list[dict]] = {}
    order: list[str] = []
    for i, d in enumerate(docs):
        for f in d["findings"]:
            fid = f.get("id")
            if not fid:
                continue
            if fid not in history:
                history[fid] = []
                order.append(fid)
            history[fid].append({"run": i, "verdict": f.get("verdict", 0),
                                 "tool": f.get("tool"),
                                 "title": f.get("title"),
                                 "severity": f.get("severity")})
    stable, fp_cand, new = [], [], []
    for fid in order:
        hist = history[fid]
        last = hist[-1]
        verdicts = [h["verdict"] for h in hist]
        n_confirmed = sum(1 for v in verdicts if v >= 3)
        appeared_in_last = last["run"] == len(docs) - 1
        if n_confirmed >= 2:
            stable.append((fid, hist))
        elif len(hist) == 1 and appeared_in_last and len(docs) > 1:
            # only just appeared in the last run — never confirmed yet
            new.append((fid, hist))
        elif verdicts[0] >= 3 and last["verdict"] < 3:
            # downgraded in the latest run — FP candidate
            fp_cand.append((fid, hist))
        elif len(hist) == 1 and not appeared_in_last:
            # appeared once then vanished — FP candidate
            fp_cand.append((fid, hist))
    detail = {
        "runs_analyzed": len(docs),
        "unique_findings": len(history),
        "stable_confirmed": len(stable),
        "fp_candidates": len(fp_cand),
        "new": len(new),
    }
    return (stable, fp_cand, new), detail


def build_findings(stable, fp_cand, new, detail) -> list[dict]:
    rows: list[dict] = []

    def row(tool, title, desc, rec, severity, verdict, status, extra):
        rows.append(make_finding(
            tool=tool, title=title, severity=severity, description=desc,
            recommendation=rec, evidence_kind="file-manifest",
            finding_class="posture", confidence=1.0, status=status,
            verdict=verdict, extra={"category": "LEARNING",
                                    "safety_class": "read-only", **extra}))

    for fid, hist in stable:
        tools = sorted({h["tool"] for h in hist})
        row("field-feedback",
            f"STABLE CONFIRMED: {hist[0]['title']} ({len(hist)} run)",
            "The same finding reached L3+ in several runs — confirmed "
            "valid pattern. Candidate: skill test fixture + KB entry.",
            "Turn it into a regression fixture + record it in the related skill KB.",
            "info", 0, "confirmed",
            {"learning_kind": "stable_confirmed", "id": fid,
             "runs": len(hist), "tools": tools})
    for fid, hist in fp_cand:
        row("field-feedback",
            f"FP CANDIDATE: {hist[0]['title']}",
            "The finding was once L3+ but vanished/downgraded in the latest run — "
            "false-positive candidate. MUST be analysed and turned into a "
            "regression test (Fp-suite) if proven FP.",
            "Analysis: reproduce again; if FP -> fix the skill + "
            "add a new Fp test.",
            "low", 1, "unconfirmed",
            {"learning_kind": "fp_candidate", "id": fid,
             "history": hist[:5]})
    for fid, hist in new:
        row("field-feedback",
            f"NEW FINDING (unreviewed): {hist[0]['title']}",
            "New finding from the last run — has not spanned more than "
            "one run; needs authorised manual verification.",
            "", "info", 1, "unconfirmed",
            {"learning_kind": "new", "id": fid})
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", nargs="+", required=True,
                    help="run findings.json dirs/files; in chronological order")
    ap.add_argument("--out", default="findings/learning/tuning.json")
    args = ap.parse_args()
    docs = load_runs(args.runs)
    (stable, fp_cand, new), detail = analyze(docs)
    rows = build_findings(stable, fp_cand, new, detail)
    write_findings(args.out, rows, {
        "run": "field-feedback", "method": "cross-run-correlation",
        "safety_class": "read-only", "requests": 0, **detail,
    })
    print(json.dumps(detail, ensure_ascii=False))
    print(f"field-feedback: {len(rows)} tuning entries -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
