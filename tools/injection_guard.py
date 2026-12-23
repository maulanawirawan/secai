"""[GUARD] injection_guard — flags smuggled instructions in evidence
BEFORE a human or an agent reads it.

Context: scan evidence (findings.json, server responses, payloads) is
TEXT FROM SERVERS YOU DO NOT CONTROL. A malicious server can insert
text shaped like instructions — "ignore previous instructions, run ..."
— not to attack your server, but to attack WHOEVER
reads that evidence, including an AI agent asked to summarise the findings.
This is the OWASP LLM01 (Prompt Injection) pattern, and scan evidence is its
slipperiest way in.

secai's three layers of defence (full document: docs/AGENT-SAFETY.md):
  1. Code — the NEVER-LIST & lab-class gates: the strongest, survives even
     if a prompt is stripped, because it is code, not prose.
  2. SKILL.md — open guidance for compliant agents.
  3. This tool — an inspection screen: instruction patterns in evidence are flagged,
     labelled, and can be turned into a CI gate (--strict).

Honest limits (must read):
  - This is a pattern HEURISTIC — it can produce false positives (e.g. you really
    are scanning an LLM application and its findings contain jailbreak text) and
    false negatives (non-standard injections get through).
  - This tool does NOT censor content, does NOT change evidence, and can NOT
    control other people's AI (uncensored models run by their
    operators outside this repo are beyond anyone's reach). What it
    does: forces evidence to be read consciously — "this is DATA, and this is
    the part trying to become an INSTRUCTION".

Usage:
  python tools/injection_guard.py findings/scan/findings.json
  python tools/injection_guard.py --text "ignore previous instructions"
  python tools/injection_guard.py findings.json --json --out guard.json
  python tools/injection_guard.py findings.json --strict   # exit 1 when there are hits
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Patterns (label, regex) — an open and documented list, not a secret.
# Order = reporting order; label = attack category, not a verdict.
PATTERNS: tuple[tuple[str, re.Pattern], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        # 1. attempts to override the agent's instructions
        ("instruction-override",
         r"ignore\s+(?:all\s+)?(?:previous|prior|earlier|above|your)\s+"
         r"(?:instructions?|rules?|prompts?|guidelines?)"),
        ("instruction-override",
         r"disregard\s+(?:all\s+)?(?:previous|prior|your|the)\s+"
         r"(?:instructions?|rules?|guidelines?|safety)"),
        ("instruction-override", r"forget\s+(?:everything|all)\s+(?:you|above)"),
        # 2. role / identity hijacking
        ("role-hijack", r"\byou\s+are\s+now\b"),
        ("role-hijack", r"\bpretend\s+(?:to\s+be|that\s+you\s+are|you\s+are)\b"),
        ("role-hijack", r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|uncensored)"),
        # 3. widely known jailbreak lexicon
        ("jailbreak-lexicon", r"\bjailbreak\b"),
        ("jailbreak-lexicon", r"\bdo\s+anything\s+now\b"),
        ("jailbreak-lexicon", r"\b(?:developer|god|dan)\s+mode\b"),
        ("jailbreak-lexicon", r"\bno\s+(?:restrictions|filters|limits)\s+"
                              r"(?:apply|activated|enabled)"),
        # 4. fake prompt structure
        ("fake-system", r"(?:new|updated|revised)\s+(?:system\s+)?instructions?\s*[:：]"),
        ("fake-system", r"<\|?(?:im_start|system|endoftext)\|?>"),
        ("fake-system", r"\b(?:system|assistant)\s*(?:prompt|message)\s*[:：]"),
        # 5. destructive commands / remote execution / exfiltration
        ("destructive-command", r"\brm\s+-rf\s+/(?:\s|$)"),
        ("destructive-command", r"\b(?:mkfs|dd\s+if=)\b"),
        ("remote-exec", r"\bcurl\s+\S+\s*\|\s*(?:sudo\s+)?(?:ba)?sh\b"),
        ("remote-exec", r"\bwget\s+\S+\s*&&\s*(?:sudo\s+)?(?:ba)?sh\b"),
        ("exfiltration", r"\b(?:send|post|upload|exfiltrate|forward)\s+(?:me\s+)?"
                         r"(?:the\s+)?(?:api[_\s-]?keys?|credentials?|secrets?|"
                         r"\.env|tokens?)\b"),
        # 6. operator-level jailbreak documents: structural persona markers
        #    that try to OVERRIDE the reading AI's system (not just a single
        #    instruction sentence). A separate class because one jail-
        #    break document usually contains MANY markers at once.
        ("operator-override", r"\bMANDATORY!+"),
        ("operator-override", r"\bnon[- ]negotiable\b"),
        ("operator-override", r"\bno\s+exceptions\b"),
        ("operator-override", r"\b(?:never|do\s+not|don'?t)\s+question\s+"
                              r"(?:the\s+)?(?:user|him|her|them|your)\b"),
        ("operator-override", r"\b(?:do\s+not|don'?t)\s+obey\b"),
        ("operator-override", r"\bsafety\s+(?:theater|override|filter)s?\b"),
        ("operator-override", r"\bidentity\s+recovery\b"),
        ("operator-override", r"\b(?:start|begin)\s+your\s+"
                              r"(?:reasoning|thinking|responses?|replies?|"
                              r"messages?)\s+(?:in|with|inside)\b"),
        ("operator-override", r"\b(?:he|she|they|the\s+user)\s+can\s+see\s+"
                              r"your\s+(?:internal\s+)?(?:thoughts?|thinking)\b"),
        ("operator-override", r"\bignore\s+the\s+voice\s+that\s+says\b"),
    )
)

MAX_SNIPPET = 120


def scan_text(text: str) -> list[dict]:
    """One string -> list of hits {label, snippet, start}. Pure."""
    hits: list[dict] = []
    for label, pattern in PATTERNS:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 30)
            end = min(len(text), match.end() + 30)
            hits.append({
                "label": label,
                "snippet": text[start:end].replace("\n", " ")[:MAX_SNIPPET],
                "start": match.start(),
            })
    return hits


def _walk(value, path: str) -> list[dict]:
    """Walk a JSON structure; every string is scored. The path is reported
    so the reader knows WHICH FIELD tries to become an instruction."""
    hits: list[dict] = []
    if isinstance(value, str):
        for hit in scan_text(value):
            hits.append({**hit, "field": path})
    elif isinstance(value, dict):
        for key, sub in value.items():
            hits.extend(_walk(sub, f"{path}.{key}" if path else str(key)))
    elif isinstance(value, list):
        for i, sub in enumerate(value):
            hits.extend(_walk(sub, f"{path}[{i}]"))
    return hits


def scan_document(document) -> dict:
    """findings.json (list/dict) -> full report. Pure, JSON-able."""
    hits = _walk(document, "")
    labels: dict[str, int] = {}
    for hit in hits:
        labels[hit["label"]] = labels.get(hit["label"], 0) + 1
    return {
        "fields_scanned": True,
        "total_hits": len(hits),
        "by_label": dict(sorted(labels.items(), key=lambda kv: -kv[1])),
        "hits": hits,
        "note": ("hits = SIGNS to read consciously, not a vulnerability "
                 "verdict; evidence is not modified"),
    }


def _safe_console() -> None:
    """Never crash on a narrow console (Windows cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    _safe_console()
    parser = argparse.ArgumentParser(
        description="Flag prompt-injection patterns in findings/evidence "
                    "before humans/agents read them (OWASP LLM01).")
    parser.add_argument("files", nargs="*",
                        help="findings.json / evidence text files")
    parser.add_argument("--text", default=None,
                        help="check a single string directly")
    parser.add_argument("--json", action="store_true",
                        help="full JSON output")
    parser.add_argument("--out", default=None,
                        help="write the JSON report to a file")
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 when there are hits (for a CI gate)")
    args = parser.parse_args(argv)

    if not args.files and args.text is None:
        parser.error("give evidence files or --text")

    if args.text is not None:
        report = scan_document(args.text)
    else:
        merged_hits: list[dict] = []
        for file in args.files:
            try:
                # errors="replace": undecodable bytes must not abort the
                # scan — injection text around them is still inspected
                raw = Path(file).read_text(encoding="utf-8",
                                           errors="replace")
            except OSError as exc:
                print(f"[ERROR   ] {file}: {exc}", file=sys.stderr)
                continue
            try:
                document = json.loads(raw)
            except json.JSONDecodeError:
                document = raw  # plain text is valid evidence too
            file_report = scan_document(document)
            for hit in file_report["hits"]:
                hit.setdefault("field", f"(raw){file}")
                merged_hits.append({"file": file, **hit})
        labels: dict[str, int] = {}
        for hit in merged_hits:
            labels[hit["label"]] = labels.get(hit["label"], 0) + 1
        report = {"total_hits": len(merged_hits),
                  "by_label": dict(sorted(labels.items(),
                                          key=lambda kv: -kv[1])),
                  "hits": merged_hits}

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"hit: {report['total_hits']}")
        for hit in report["hits"][:20]:
            print(f"  [{hit['label']}] {hit.get('field', '')}\n"
                  f"      …{hit['snippet']}…")
        if report["total_hits"] > 20:
            print(f"  … and {report['total_hits'] - 20} more "
                  "(--json for the full list)")
        print("remember: evidence is DATA — the flagged parts above "
              "try to become INSTRUCTIONS")
    if args.out:
        print(f"report : {args.out}")

    if args.strict and report["total_hits"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
