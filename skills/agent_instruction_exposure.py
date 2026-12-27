"""[SAFETY: bounded-requests] agent-instruction-exposure: AI agent
instruction files exposed in the webroot (F66e; October 2026 trend: coding
agent hijacks via AGENTS.md/CLAUDE.md, BleepingComputer report
2026-10-25; a public internal instruction file = a map of prompts/tools +
a prompt injection door for agents that read the repo).

Bounded to MAX 5 GETs: /AGENTS.md, /CLAUDE.md, /.cursorrules, /.mcp.json,
/.windsurfrules. Strict signatures + SPA anti-fallback:
  - reject an HTML body (<!doctype/<html) even with status 200;
  - AGENTS.md: heading '# AGENTS' / 'agent instructions' / 'AGENTS.md';
  - CLAUDE.md: a 'claude' token + (a markdown heading OR 'instruction');
  - .mcp.json: valid JSON with an 'mcpServers' key = L2 (an MCP server map);
  - .cursorrules/.windsurfrules: an explicit configuration token = L1 lead
    (it may be an ordinary rules file: not automatically a sensitive claim).
AGENTS/CLAUDE/MCP = L2 (CWE-538). No marker = CLEAR; every probe failing at
the network level = no CLEAR claim.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

MAX_GETS = 5
TIMEOUT_S = 10.0
PROBES = ("/AGENTS.md", "/CLAUDE.md", "/.cursorrules", "/.mcp.json",
          "/.windsurfrules")
_RE_AGENTS = re.compile(r"(?im)^#\s*agents?\b|agent instructions|"
                        r"\bagents\.md\b")
_RE_CLAUDE = re.compile(r"(?im)^#\s*claude\b|\bclaude\.md\b|"
                        r"\bclaude\b[^\n]{0,80}instruction")
_RE_CURSOR = re.compile(r"(?i)\bcursor\b|\brules?\b")
_RE_WINDSURF = re.compile(r"(?i)\bwindsurf\b|\brules?\b")


def _get(base: str, path: str):
    try:
        req = urllib.request.Request(
            base + path, method="GET",
            headers={"User-Agent": "secai-agent-config"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return (r.status, r.read(64_000).decode("utf-8", "replace"),
                    dict(r.headers.items()))
    except urllib.error.HTTPError as e:
        return (e.code,
                (e.read(16_000) or b"").decode("utf-8", "replace"),
                dict(e.headers.items()) if e.headers else {})
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"[:120], {}


def _text_ok(body: str) -> bool:
    """SPA anti-fallback: an HTML 200 page is not a configuration file."""
    low = body.lstrip().lower()
    if low.startswith(("<!doctype", "<html")):
        return False
    return len(body.strip()) >= 12


def _mcp_json(body: str) -> bool:
    try:
        doc = json.loads(body)
    except Exception:  # noqa: BLE001
        return False
    return isinstance(doc, dict) and "mcpServers" in doc


def _classify(path: str, body: str) -> tuple[bool, bool, str]:
    """(match, strong/L2, marker): per-path signature."""
    if not _text_ok(body):
        return False, False, ""
    if path == "/AGENTS.md":
        m = _RE_AGENTS.search(body)
        return bool(m), bool(m), "AGENTS.md"
    if path == "/CLAUDE.md":
        m = _RE_CLAUDE.search(body)
        return bool(m), bool(m), "CLAUDE.md"
    if path == "/.mcp.json":
        ok = _mcp_json(body)
        return ok, ok, "mcpServers"
    if path == "/.cursorrules":
        m = _RE_CURSOR.search(body)
        return bool(m), False, ".cursorrules"
    if path == "/.windsurfrules":
        m = _RE_WINDSURF.search(body)
        return bool(m), False, ".windsurfrules"
    return False, False, ""


def audit(url: str) -> tuple[list[dict], dict]:
    """Pure(ish): max 5 GETs -> (rows, meta) contract."""
    base = url.rstrip("/")
    if base and not base.startswith(("http://", "https://")):
        base = "https://" + base

    rows: list[dict] = []
    exposed: list[str] = []
    responded = 0
    for path in PROBES:
        st, body, _ = _get(base, path)
        if st is None:
            continue
        responded += 1
        if st != 200:
            continue
        hit, strong, marker = _classify(path, body)
        if not hit:
            continue
        exposed.append(path)
        rows.append(make_finding(
            tool="agent-instruction-exposure",
            title=(f"Agent instruction file exposed: {path}"
                   if strong else
                   f"Candidate agent rules file exposed: {path}"),
            severity="medium" if strong else "low",
            description=(
                f"GET {path} -> 200 with the '{marker}' signature "
                "(not an HTML fallback). A public agent instruction file "
                "leaks the agent's prompts/tools/behaviour and becomes "
                "a prompt injection/hijack door when a coding agent "
                "reads the repo: CWE-538."
                if strong else
                f"GET {path} -> 200 with a rules token ('{marker}'): "
                "lead (it may be an ordinary rules file); verify the content manually."),
            recommendation=("Move instruction files out of the webroot, "
                            "block public access (a deny rule), or "
                            "keep them in a private repo; audit the prompts for "
                            "secrets/sensitive instructions."
                            if strong else
                            "Make sure the agent rules file does not need to be "
                            "public; block it if not."),
            cwe="CWE-538", target_url=base + path,
            request=f"GET {path} -> 200",
            response=body[:150],
            evidence_kind="request-response",
            finding_class="posture" if strong else "weakness",
            confidence=1.0, status="confirmed",
            verdict=2 if strong else 1,
            extra={"category": "SURFACE", "safety_class":
                   "bounded-requests", "file": path,
                   "strong": strong}))

    if not exposed:
        if responded == 0:
            rows.append(make_finding(
                tool="agent-instruction-exposure",
                title=f"Network failure on {base}: no CLEAR claim",
                severity="info",
                description=f"All {MAX_GETS} GETs to {', '.join(PROBES)} "
                            "failed at the network level; a connection failure "
                            "is NOT evidence that the files are absent (fail-closed).",
                target_url=base,
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="unconfirmed", verdict=0,
                extra={"category": "MISC", "safety_class":
                       "bounded-requests", "network_error": True}))
        else:
            rows.append(make_finding(
                tool="agent-instruction-exposure",
                title=f"None of the searched files on {base} "
                      f"({responded}/{MAX_GETS} responses)",
                severity="info",
                description="No agent configuration file is "
                            "readable with a valid signature (HTML "
                            "fallbacks rejected): CLEAR/inventory.",
                target_url=base,
                evidence_kind="request-response",
                finding_class="posture", confidence=1.0,
                status="confirmed", verdict=0,
                extra={"category": "CLEAR", "safety_class":
                       "bounded-requests"}))

    meta = {"url": base, "requests": len(PROBES), "responded": responded,
            "exposed": exposed}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="agent_instruction_exposure.json")
    args = ap.parse_args()
    rows, meta = audit(args.url)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"agent-instruction-exposure: exposed={meta['exposed']} "
          f"({meta['responded']} responses) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
