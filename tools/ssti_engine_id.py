r"""[SAFETY: read-only] ssti_engine_id — identifies the template engine from
SSTI probe EVIDENCE (offline JSON/JSONL) for T1190/T1059.007. NO
network.

Input -> mechanism -> output:
  - Input : a JSON file (array) or JSONL, one object per line:
            {"payload": "<string sent>", "response": "<body>"}.
            Accepted aliases: probe/payload, response/body.
  - Mechanism: (1) arithmetic EVALUATION detection: results computed by us
            ({{7*7}} -> 49, {{8*7}} -> 56, ${7*7}, #{7*7}, <%= 7*7 %>,
            {7*7}, {{= 7*7}}) then matched against the response — responses
            that echo the raw payload are rejected (the template is escaped);
            (2) an ENGINE decision tree from public discriminators:
            {{7*'7'}} -> 7777777 = Jinja2 / 49 = Twig; ${.now} = 
            Freemarker; #set($a=1)$a = Velocity; {php} = Smarty;
            {{'test'.class}} = Pebble; {{config}} = Flask/Jinja2;
            (3) RCE markers: payloads with execution tokens (popen/exec/
            system/Runtime) AND responses with command output patterns
            (uid=/gid=) = proof of real execution in the evidence.
  - Output: findings {check, severity, payload, message} + engine identity
            (name/confidence/discriminators) + notes on discriminators NOT YET
            in the evidence (fail-closed: an engine without discriminators is NEVER
            reported as "clear").

Checks:
  ssti-eval-confirmed  (high)   : >= 2 different arithmetic payloads evaluated
                                  with correct results (differential) AND the raw
                                  payload is not echoed (T1190/T1059.007).
  ssti-eval-lead       (medium) : only one payload matches — needs a second
                                  discriminating probe before calling it confirmed.
  rce-marker           (high)   : the response to an execution payload contains
                                  output shell (uid=/gid=...).
  engine-identified    (info)   : engine identified from discriminators
                                  (does not trigger exit 1).

Fail-closed:
  - Invalid evidence / zero parsed probes -> exit 2.
  - Engine discriminators not available in the evidence are recorded in notes as
    recommended probes; the engine decision always carries an explicit
    confidence ("tentative" when there is only one weak discriminator).
  - Responses that echo the payload are NOT counted as evaluation (escape
    anti-FP).

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/ssti_engine_id.py --probes probe-evidence.jsonl
  python tools/ssti_engine_id.py --probes burp-intruder.json --fail-on medium
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.ssti-engine-id/1"
MAX_FILE_BYTES = 16 * 1024 * 1024

# Universal arithmetic payloads (per syntax) -> results computed by us.
MATH_PAYLOADS: "dict[str, int]" = {
    "{{7*7}}": 49,      # Jinja2, Twig
    "{{8*7}}": 56,
    "${7*7}": 49,       # Freemarker, Velocity, Spring EL
    "#{7*7}": 49,       # Thymeleaf, Ruby ERB
    "<%= 7*7 %>": 49,   # ERB (Ruby), EJS (Node)
    "{7*7}": 49,        # Smarty
    "{{= 7*7}}": 49,    # doT.js
}

# Engine discriminators (public PayloadsAllTheThings/SSTImap concepts, rewritten).
DISCRIMINATORS: "list[dict]" = [
    {"payload": "{{7*'7'}}", "engine": "jinja2",
     "contains": "7777777", "note": "python str*int"},
    {"payload": "{{7*'7'}}", "engine": "twig",
     "contains": "49", "note": "php loose math"},
    {"payload": "${.now}", "engine": "freemarker",
     "contains": None, "note": "date/time rendered"},
    {"payload": "#set($a=1)$a", "engine": "velocity",
     "contains": "1", "note": "assign+ref"},
    {"payload": "{php}1{/php}", "engine": "smarty",
     "contains": "1", "note": "tag php (Smarty <3.1)"},
    {"payload": "{{'test'.class}}", "engine": "pebble",
     "contains": None, "note": "java introspection"},
    {"payload": "{{config}}", "engine": "jinja2-flask",
     "contains": None, "note": "Flask configuration dump"},
]

# Execution tokens in the payload + shell output patterns in the response (anti-FP:
# both must be present TOGETHER on the same probe).
EXEC_TOKENS = re.compile(
    r"popen\(|\.exec\(|system\(|Runtime\.getRuntime|ExecuteShellCommand"
    r"|Execute\(", re.I)
SHELL_OUTPUT = re.compile(r"\buid=\d+\(|\bgid=\d+\(|root:")

_RE_JSONL = re.compile(r"^\s*(\[|\{)")


def load_probes(path: Path) -> "list[dict]":
    """Read JSON array / JSONL probe evidence -> list of {payload, response}."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"evidence unreadable: {exc}") from exc
    if len(raw.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError("evidence exceeds size limit")
    records: list[dict] = []
    stripped = raw.strip()
    if not stripped:
        raise ValueError("empty evidence")
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON array: {exc}") from exc
        if not isinstance(data, list):
            raise ValueError("JSON is not an array")
        records = data
    else:
        for lineno, line in enumerate(raw.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"JSONL line {lineno} is invalid: {exc}") from exc
    probes: list[dict] = []
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        payload = rec.get("payload", rec.get("probe"))
        response = rec.get("response", rec.get("body"))
        if isinstance(payload, str) and isinstance(response, str):
            probes.append({"payload": payload, "response": response})
    if not probes:
        raise ValueError("zero valid probes (needs payload+response fields)")
    return probes


def _echoed(payload: str, response: str) -> bool:
    """The raw payload appears exactly in the response = escaped, not evaluated."""
    return payload in response


def analyze(probes: "list[dict]") -> "dict":
    """Analyse probe evidence -> findings + engine + notes (deterministic)."""
    by_payload: "dict[str, list[str]]" = {}
    for p in probes:
        by_payload.setdefault(p["payload"], []).append(p["response"])

    findings: "list[dict]" = []
    matched_math: "list[dict]" = []
    for payload, expected in MATH_PAYLOADS.items():
        for resp in by_payload.get(payload, []):
            if _echoed(payload, resp):
                continue
            if str(expected) in resp:
                matched_math.append(
                    {"payload": payload, "expected": expected})

    evaluated = {m["payload"] for m in matched_math}
    if len(evaluated) >= 2:
        findings.append({
            "check": "ssti-eval-confirmed", "severity": "high",
            "payload": sorted(evaluated)[0],
            "message": (
                "Template evaluation confirmed via differential "
                f"({len(evaluated)} arithmetic payload results appear in the "
                "response without echoing the raw payload) — the input is processed "
                "as an expression by the template engine (T1190/T1059.007)."),
        })
    elif len(evaluated) == 1:
        findings.append({
            "check": "ssti-eval-lead", "severity": "medium",
            "payload": sorted(evaluated)[0],
            "message": (
                "One arithmetic payload evaluated (lead) — send a second "
                "discriminating probe (e.g. {{8*7}} -> 56) before confirming."),
        })

    # RCE marker: execution tokens in the payload + shell output patterns in the response.
    for p in probes:
        if not EXEC_TOKENS.search(p["payload"]):
            continue
        if SHELL_OUTPUT.search(p["response"]):
            findings.append({
                "check": "rce-marker", "severity": "high",
                "payload": p["payload"],
                "message": (
                    "The execution probe response contains shell output patterns "
                    "(uid=/gid=) — proof of real command execution; do not "
                    "send destructive payloads, record it as RCE."),
            })
            break

    # Engine decision tree.
    engine_hits: "list[str]" = []
    weak_hits: "list[str]" = []
    for disc in DISCRIMINATORS:
        for resp in by_payload.get(disc["payload"], []):
            if _echoed(disc["payload"], resp):
                continue
            if disc["contains"] is not None:
                if disc["contains"] in resp:
                    engine_hits.append(disc["engine"])
            else:
                # Discriminators without a literal: a non-echo response that differs from
                # plain math = a weak signal (needs operator context).
                weak_hits.append(disc["engine"])
    engine = None
    if engine_hits:
        winner = max(set(engine_hits), key=engine_hits.count)
        engine = {"name": winner, "confidence": "identified",
                  "discriminators": sorted(set(engine_hits))}
    elif weak_hits:
        engine = {"name": sorted(set(weak_hits))[0],
                  "confidence": "tentative",
                  "discriminators": sorted(set(weak_hits))}
    if engine is not None:
        findings.append({
            "check": "engine-identified", "severity": "info",
            "payload": "",
            "message": (
                f"Template engine: {engine['name']} "
                f"(confidence {engine['confidence']}; discriminators: "
                f"{', '.join(engine['discriminators'])})."),
        })

    # Fail-closed notes: discriminators not yet in the evidence.
    seen_payloads = {p["payload"] for p in probes}
    missing = [d["payload"] for d in DISCRIMINATORS
               if d["payload"] not in seen_payloads]
    notes: "list[str]" = []
    if missing:
        notes.append(
            "discriminators not tested yet (send these probes when the engine is unclear): "
            + "; ".join(sorted(set(missing))))
    if not evaluated:
        notes.append(
            "no arithmetic payload evaluated in the evidence — NOT "
            "reported as clean when the evidence does not cover the standard "
            "polyglot probes; add {{7*7}}+{{8*7}} before concluding.")
    notes.append(
        "offline analysis of probe evidence; live probe execution = the "
        "SstiEvalPlaybook/authorised lab domain, not this tool.")

    return {"findings": findings, "engine": engine, "notes": notes,
            "math_evaluated": sorted(evaluated)}


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Identify the template engine from SSTI probe evidence "
                    "(offline, zero network).")
    ap.add_argument("--probes", required=True,
                    help="JSON array / JSONL probe evidence "
                         "(field: payload+response)")
    ap.add_argument("--fail-on", default="high",
                    choices=["medium", "high"],
                    help="minimum severity that triggers exit 1 (default high)")
    ap.add_argument("--out", default=None,
                    help="write the JSON report to a file (default stdout)")
    args = ap.parse_args(argv)

    path = Path(args.probes)
    try:
        probes = load_probes(path)
    except ValueError as exc:
        print(json.dumps({
            "schema": SCHEMA, "error": str(exc), "source": str(path),
        }, ensure_ascii=False), file=sys.stderr)
        return 2

    result = analyze(probes)
    threshold = SEVERITY_ORDER[args.fail_on]
    hit = [f for f in result["findings"]
           if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    report = {
        "schema": SCHEMA,
        "source": str(path),
        "probes_evaluated": len(probes),
        "math_evaluated": result["math_evaluated"],
        "engine": result["engine"],
        "findings": result["findings"],
        "notes": result["notes"],
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
