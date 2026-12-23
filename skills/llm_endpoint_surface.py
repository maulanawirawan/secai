"""[SAFETY: read-only] llm-endpoint-surface: AI/LLM surface from HTML/JS evidence

Batch 10 / F44 (docs/TOPIC-RESEARCH-AI-2026-10.md section 3): maps the
target's own AI/LLM surface FROM stored EVIDENCE, ZERO requests.
EXPLICIT markers only (generation API paths, model names, related
frameworks) = L1 inventory; no marker = CLEAR. Anti-FP: strict tokens;
generic words ("chat", "ai", "bot") are NEVER counted; no guessing.

Evidence from the raw evidence file (same pattern as tech-fingerprint): --from-raw.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

# Unambiguous generation/LLM API paths (explicit version / vendor name)
RE_API_PATH = re.compile(
    r"(?:/v1/chat/completions|/v1/completions|/v1/messages|"
    r"/v1beta/models|/api/generate|/api/embeddings|/api/embed|"
    r"/api/tags)", re.I)
# Model names: a vendor token + a version/size marker, not a common word
RE_MODEL = re.compile(
    r"\b(?:gpt-[0-9o]|claude-[a-z0-9]|llama-?[0-9]|gemini-[0-9.]|"
    r"mistral-[0-9a-z]|mixtral|qwen[0-9.-]|deepseek-?|phi-[0-9]|"
    r"granite-[0-9])", re.I)
# AI frameworks/runtimes explicitly named in the evidence
RE_FRAMEWORK = re.compile(
    r"\b(?:openai|anthropic|ollama|vllm|llamacpp|llama\.cpp|langchain|"
    r"llamaindex|text-generation-webui|open-webui|lobechat|nextchat)\b",
    re.I)


def audit(url: str, evidence: str) -> tuple[list[dict], dict]:
    """Pure: HTML/JS evidence -> (rows, meta) contract. L1 inventory per
    marker class (max 1 row per class, the markers go in extra)."""
    blob = evidence or ""
    api_paths = sorted(set(m.group(0).lower()
                           for m in RE_API_PATH.finditer(blob)))[:12]
    models = sorted(set(m.group(0).lower()
                        for m in RE_MODEL.finditer(blob)))[:12]
    frameworks = sorted(set(m.group(0).lower()
                            for m in RE_FRAMEWORK.finditer(blob)))[:12]
    detected = []
    if api_paths:
        detected.append(("LLM generation API", api_paths))
    if models:
        detected.append(("model name", models))
    if frameworks:
        detected.append(("AI framework/runtime", frameworks))
    rows: list[dict] = []
    if detected:
        detail = "; ".join(f"{label}: {', '.join(mark)}"
                           for label, mark in detected)
        rows.append(make_finding(
            tool="llm-endpoint-surface",
            title=f"AI/LLM surface detected in the evidence for {url}",
            severity="info",
            description=f"EXPLICIT AI/LLM markers in the stored evidence "
                        f"(inventory, ZERO requests): {detail}. This surface "
                        "belongs in a posture test plan (e.g. the "
                        "prompt-injection playbook against the target's "
                        "own generation endpoints).",
            recommendation="Test the posture of the target's own generation "
                           "endpoints (prompt injection) in authorised scope.",
            cwe=None, target_url=url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SURFACE", "safety_class": "read-only",
                   "api_paths": api_paths, "models": models,
                   "frameworks": frameworks}))
    else:
        rows.append(make_finding(
            tool="llm-endpoint-surface",
            title=f"No explicit AI/LLM marker in the evidence for {url}",
            severity="info",
            description="No generation API path, model name or explicit "
                        "AI framework in the evidence: no AI surface "
                        "observed (CLEAR/inventory, ZERO requests).",
            target_url=url,
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "read-only",
                   "api_paths": [], "models": [], "frameworks": []}))
    return rows, {"url": url, "requests": 0,
                  "api_paths": api_paths, "models": models,
                  "frameworks": frameworks}


def main() -> int:
    ap = argparse.ArgumentParser(
        description="[SAFETY: read-only] llm-endpoint-surface from evidence")
    ap.add_argument("--url", default="@(unknown)")
    ap.add_argument("--from-raw", required=True,
                    help="stored HTML/JS evidence file (ZERO requests)")
    ap.add_argument("--out", default="llm_endpoint_surface.json")
    args = ap.parse_args()
    p = Path(args.from_raw)
    if not p.exists():
        print(f"evidence missing: {p} (fail-closed, ZERO requests)",
              file=sys.stderr)
        return 2
    evidence = p.read_text(encoding="utf-8", errors="replace")
    rows, meta = audit(args.url, evidence)
    write_findings(args.out, rows, {**meta, "safety_class": "read-only"})
    n = 1 if meta["api_paths"] or meta["models"] or meta["frameworks"] else 0
    print(f"llm-endpoint-surface: {n} AI surface (0 request) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
