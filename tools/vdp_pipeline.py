"""[F27] VDP pipeline — a classic recon pipeline (Kali-style subfinder/httpx/katana/dalfox)
inside SecAI's discipline: policy-gated, bounded, zero-FP.

Tahapan per program (programs/index.json):
  enum   — subdomain-enum-surface + ct-inventory (read-only, data
           public data via DoH/CT) -> candidate hosts, split later
  alive  — ONE GET per candidate (max --max-hosts, default 25):
           live/dead classification (httpx counterpart) + banner posture
  surf   — ONE GET per live host (max --max-surf, default 10):
           js-endpoints + form/param discovery (katana-lite counterpart,
           NOT a deep crawl)
  xss    — skills/xss_reflect_check.py (benign-marker dalfox
           counterpart, 1 request/param, L2 lead): GATED — requires
           --scope-ack AND program accepted=true AND the scope
           allows it (fail-closed; automated scanners against production
           are generally forbidden by VDPs — check the rules first)
  report — a markdown report package per program (classification, evidence,
           reporting channel from security.txt / report_channel) + one
           merged findings.json via tools/merge_findings.py

All output goes to findings/vdp/<program>/<run-id>/. Without --program
and --domains, the tool is a no-op with an audit line (fail-closed, the
empty discovery-seeds pattern).
"""
from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "skills"))
sys.path.insert(0, str(ROOT))

from ua import user_agent  # noqa: E402

INDEX = ROOT / "programs" / "index.json"
UA = user_agent()
MAX_HOSTS_DEFAULT = 25
MAX_SURF_DEFAULT = 10
MAX_XSS_PARAMS = 8


def _run_skill(script: str, args: list[str], out: Path,
               timeout: int = 180) -> dict | None:
    """Run a python skill (findings.json contract). Returns doc/None."""
    p = out / f"{Path(script).stem}.findings.json"
    cmd = [sys.executable, str(ROOT / "skills" / script), *args,
           "--out", str(p)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       cwd=str(ROOT))
    if r.returncode != 0 or not p.exists():
        print(f"[vdp] skill {script} failed rc={r.returncode}: "
              f"{(r.stderr or '')[-200:]}", file=sys.stderr)
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _extract_candidates(doc: dict, domain: str) -> list[str]:
    """Pull candidate hosts from enum skill output: a JSON list in the
    response (the SURFACE skill shape) or a list in meta (hostnames)."""
    cands: list[str] = []
    for f in doc.get("findings", []):
        val = (f.get("response") or "").strip()
        try:
            arr = json.loads(val)
            if isinstance(arr, list):
                cands.extend(str(x).strip().lower() for x in arr)
        except Exception:
            for tok in val.replace(",", " ").split():
                tok = tok.strip().strip("`").lower()
                cands.append(tok)
    data = doc.get("data", {})
    for key in ("hostnames", "subdomains", "candidates"):
        v = data.get(key)
        if isinstance(v, list):
            cands.extend(str(x).strip().lower() for x in v)
    out: list[str] = []
    for c in cands:
        if c.startswith("*.") or not c.endswith(domain):
            continue
        if c not in out:
            out.append(c)
    return out


def _load_program(pid: str) -> dict:
    if not INDEX.exists():
        raise SystemExit(f"programs/index.json not found in {ROOT} — "
                         "register the program first (fail-closed)")
    try:
        idx = json.loads(INDEX.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SystemExit(f"programs/index.json is broken: {exc} "
                         "(fail-closed)")
    for pr in idx.get("programs", []):
        if pr.get("id") == pid:
            return pr
    raise SystemExit(f"program '{pid}' is not in programs/index.json "
                     "(fail-closed)")


def alive_probe(url: str, timeout: float = 12.0) -> dict:
    """ONE GET per host — live/dead classification + minimal posture."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"alive": True, "status": r.status,
                    "server": (r.headers.get("Server") or "")[:80],
                    "content_type": (r.headers.get("Content-Type") or "")[:80],
                    "hsts": bool(r.headers.get("Strict-Transport-Security")),
                    "xfo": bool(r.headers.get("X-Frame-Options")),
                    "csp": bool(r.headers.get("Content-Security-Policy"))}
    except urllib.error.HTTPError as e:
        # 4xx/5xx = the server answers -> alive
        return {"alive": True, "status": e.code, "server": "", 
                "content_type": "", "hsts": False, "xfo": False,
                "csp": False}
    except Exception as exc:
        return {"alive": False, "error": f"{type(exc).__name__}"}


def audit_inventory(base_domain: str, results: dict) \
        -> tuple[list[dict], dict]:
    """(rows, meta) from the alive check: live without key protection
    headers = an L1 posture lead; every host is recorded (inventory)."""
    from findings import make_finding
    rows: list[dict] = []
    alive = {h: r for h, r in results.items() if r.get("alive")}
    for host, r in sorted(alive.items()):
        missing = [f for f, k in (("HSTS", "hsts"), ("XFO", "xfo"),
                                  ("CSP", "csp")) if not r.get(k)]
        if missing and r.get("status") == 200:
            rows.append(make_finding(
                tool="vdp-pipeline", title=f"Security headers missing on "
                                           f"{host}: {','.join(missing)}",
                severity="low",
                description=f"Live host ({r.get('status')}) without "
                            f"{', '.join(missing)} — basic posture (lead; "
                            "the full class pair comes from the tier0 skill).",
                target_url=host, response=json.dumps(r)[:250],
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "MISC", "safety_class":
                       "bounded-requests", "missing": missing}))
    return rows, {"domain": base_domain,
                  "alive": sorted(alive), 
                  "dead": sorted(h for h, r in results.items()
                                 if not r.get("alive")),
                  "requests": len(results)}


def discover_params(url: str, body: str) -> list[str]:
    """Candidate params from form inputs + the URL query (naive, bounded)."""
    import re
    params: list[str] = []
    for m in re.finditer(r"<input[^>]+name=[\"']([a-zA-Z0-9_-]{1,40})",
                         body):
        if m.group(1).lower() not in ("csrf", "csrfmiddlewaretoken",
                                      "_token", "password"):
            params.append(m.group(1))
    for m in re.finditer(r"[?&]([a-zA-Z][a-zA-Z0-9_]{1,20})=", body):
        params.append(m.group(1))
    seen, out = set(), []
    for p in params:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out[:MAX_XSS_PARAMS]


def build_report(program: dict, domain: str, run_dir: Path) -> Path:
    """A markdown report package ready to submit to the program's official channel."""
    findings_p = run_dir / "findings.json"
    rows: list[dict] = []
    if findings_p.exists():
        try:
            rows = json.loads(findings_p.read_text(encoding="utf-8")) \
                .get("findings", [])
        except Exception:
            pass
    # substantive leads only: confirmed, not CLEAR inventory,
    # not transport error rows (unconfirmed)
    leads = [f for f in rows if f.get("verdict", 0) >= 1
             and f.get("status") == "confirmed"
             and f.get("category") not in ("CLEAR", "AMAN")]
    lines = [
        f"# VDP report — {program.get('name', domain)}", "",
        f"- Domain: `{domain}`",
        f"- Run: `{run_dir.name}` "
        f"({datetime.now(timezone.utc).isoformat(timespec='seconds')})",
        f"- Reporting channel: {program.get('report_channel', '(check the program page)')}",
        f"- Policy: {program.get('policy_url', '-')}",
        f"- Summary: {len(leads)} leads (L1/L2, no PoC yet) from "
        f"{len(rows)} audit rows — no proof, no report.", "",
        "## Findings (leads)", "",
    ]
    inv_p = run_dir / "inventory.json"
    if inv_p.exists():
        try:
            inv = json.loads(inv_p.read_text(encoding="utf-8"))
            lines += ["## Host inventory (alive/dead counterpart)", "",
                      f"- Alive: {len(inv.get('alive', []))} — "
                      + ", ".join(f"`{h}`" for h in inv.get("alive", [])),
                      f"- Dead: {len(inv.get('dead', []))} (recorded, "
                      "not reported)", ""]
        except Exception:
            pass
    if leads:
        for f in leads[:30]:
            lines += [f"### {f.get('title')}",
                      f"- Class: {f.get('category')} | "
                      f"severity: {f.get('severity')} | verdict: "
                      f"L{f.get('verdict')} | CWE: {f.get('cwe', '-')}",
                      f"- Target: {f.get('target_url')}",
                      f"- Evidence: `{(f.get('response') or '')[:200]}`",
                      f"- Recommendation: {(f.get('recommendation') or '')[:300]}",
                      ""]
    else:
        lines += ["No leads in this run (all CLEAR/inventory).", ""]
    lines += ["## Submission rules", "",
              "1. Verify the program scope + rules BEFORE sending "
              "(automation is forbidden by many VDPs).",
              "2. L1/L2 leads = posture/reflection observations; include "
              "manual reproduction steps, not a scanner.",
              "3. Do not submit execution claims (L3+) without a PoC from "
              "a playbook path the program allows.",
              "4. One report per finding; duplicate/out-of-"
              "scope findings = risk of being banned.", ""]
    p = run_dir / "report.md"
    p.write_text("\n".join(lines), encoding="utf-8")
    return p


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--program", required=True,
                    help="id program di programs/index.json")
    ap.add_argument("--domains", default="",
                    help="comma-separated scope domains (empty = the program's "
                         "main domain only; do not include anything outside "
                         "the official scope)")
    ap.add_argument("--stage", default="all",
                    choices=["enum", "alive", "surf", "xss", "report",
                             "all"])
    ap.add_argument("--max-hosts", type=int, default=MAX_HOSTS_DEFAULT)
    ap.add_argument("--max-surf", type=int, default=MAX_SURF_DEFAULT)
    ap.add_argument("--max-params", type=int, default=MAX_XSS_PARAMS)
    ap.add_argument("--scope-ack", action="store_true",
                    help="required for the xss stage (the program rules have been "
                         "read & allow it)")
    ap.add_argument("--out-root", default="findings/vdp")
    args = ap.parse_args(argv)

    program = _load_program(args.program)
    domain = program.get("domain")
    if not domain:
        print("program without a domain field — fail-closed", file=sys.stderr)
        return 2
    domains = [d.strip() for d in args.domains.split(",") if d.strip()] \
        or [domain]
    run_id = time.strftime("%Y%m%d-%H%M%S")
    run_dir = Path(args.out_root) / program["id"] / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    print(f"[vdp] program={program['id']} run={run_id} "
          f"domains={domains} stage={args.stage}")

    # ---- enum: candidate subdomains (read-only, public data)
    candidates: list[str] = []
    if args.stage in ("enum", "all"):
        for d in domains:
            for script, flag in (("subdomain_enum_surface.py", "--domain"),
                                 ("ct_inventory.py", "--domain")):
                doc = _run_skill(script, [flag, d], run_dir)
                if not doc:
                    continue
                for cand in _extract_candidates(doc, d):
                    if cand not in candidates:
                        candidates.append(cand)
        (run_dir / "enum.json").write_text(json.dumps(
            {"domain": domain, "candidates": candidates}, indent=1),
            encoding="utf-8")
        print(f"[vdp] enum: {len(candidates)} candidates")

    # ---- alive: live/dead classification (1 GET/candidate, bounded)
    inventory = {}
    if args.stage in ("alive", "all"):
        probe = candidates[:args.max_hosts] \
            if candidates else [f"www.{d}" for d in domains]
        results = {}
        for host in probe:
            url = host if host.startswith("http") else f"https://{host}"
            results[host] = alive_probe(url)
            time.sleep(0.4)  # low-and-slow
        from findings import write_findings
        rows, meta = audit_inventory(domain, results)
        write_findings(str(run_dir / "alive"), rows,
                       {**meta, "safety_class": "bounded-requests"})
        inventory = meta
        (run_dir / "inventory.json").write_text(json.dumps(
            meta, indent=1), encoding="utf-8")
        print(f"[vdp] alive: {len(meta['alive'])} alive / "
              f"{len(meta['dead'])} dead")

    # ---- surf: js-endpoints + candidate params (1 GET/host, bounded)
    surf_hosts: list[str] = []
    if args.stage in ("surf", "all"):
        from findings import write_findings
        hosts = (inventory.get("alive") or [])[:args.max_surf] or \
            [f"www.{d}" for d in domains]
        for host in hosts:
            url = host if host.startswith("http") else f"https://{host}"
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            try:
                with urllib.request.urlopen(req, timeout=12) as r:
                    body = r.read(120_000).decode("utf-8", "replace")
            except Exception as exc:
                print(f"[vdp] surf skip {host}: {type(exc).__name__}",
                      file=sys.stderr)
                continue
            ev = run_dir / (
                f"surf-{host.replace('://','_').replace('/','_')}.raw.html")
            ev.write_text(body, encoding="utf-8")
            doc = _run_skill("js_endpoints.py",
                             ["--url", url, "--from-raw", str(ev)],
                             run_dir)
            params = discover_params(url, body)
            surf_hosts.append(url)
            (run_dir / f"surf-{host.replace('://','_').replace('/','_')}"
             f".json").write_text(json.dumps(
                {"url": url, "params": params,
                 "js_endpoints": bool(doc)}, indent=1), encoding="utf-8")
            time.sleep(0.4)
        print(f"[vdp] surf: {len(surf_hosts)} hosts, candidate params "
              f"stored")

    # ---- xss: GATED (scope-ack + program accepted)
    if args.stage in ("xss", "all"):
        if not args.scope_ack:
            print("[vdp] xss stage SKIPPED — needs --scope-ack "
                  "(the program rules allow active testing)",
                  file=sys.stderr)
        elif not program.get("accepted"):
            print("[vdp] xss stage DENIED — the program is not yet accepted=true "
                  "(fail-closed)", file=sys.stderr)
        else:
            marker = f"xss-canary-{secrets.token_hex(6)}"
            for url in surf_hosts[:args.max_surf]:
                params_path = run_dir / (
                    f"surf-{url.replace('://','_').replace('/','_')}.json")
                if not params_path.exists():
                    continue
                params = json.loads(
                    params_path.read_text(encoding="utf-8"))["params"]
                if not params:
                    continue
                doc = _run_skill("xss_reflect_check.py",
                                 ["--url", url, "--scope-ack",
                                  *sum((["--param", p] for p in
                                        params[:args.max_params]), [])],
                                 run_dir)
                print(f"[vdp] xss {url}: "
                      f"{len(doc['findings']) if doc else 0} rows")

    # ---- report: merge + report package
    if args.stage in ("report", "all"):
        parts = sorted(run_dir.glob("*.findings.json"))
        if parts:
            r = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "merge_findings.py"),
                 *[str(p) for p in parts],
                 "--out", str(run_dir / "findings.json"),
                 "--run", f"vdp-{program['id']}", "--dedup-id"],
                capture_output=True, text=True, timeout=300, cwd=str(ROOT))
            if r.returncode != 0:
                print(f"[vdp] merge rc={r.returncode}: "
                      f"{(r.stderr or '')[-200:]}", file=sys.stderr)
        rp = build_report(program, domain, run_dir)
        print(f"[vdp] report: {rp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
