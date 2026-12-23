"""[F65][SAFETY: read-only] Supply-chain check — dependency hygiene
from local pin files, ZERO requests (the network is not touched).

Background (Black October 2026): a wave of supply chain compromises — LiteLLM
v1.107.0 COMPROMISED on PyPI/Docker (TeamPCP), poisoned PyPI 1.82.7/1.82.8,
Tensorlake npm 0.5.144 with a worm + "hostage token", GhostAction
via GitHub Actions, Mini Shai-Hulud/ChainDrop throughout 2026. Pattern:
release identity compromise — basic mitigation: do NOT use versions
known to be poisoned + pin with hashes.

Checks per file line (--file):
  1. (ecosystem, package, version) hits the curated blocklist
     (assets/intel/poisoned-packages.json) -> lead HIGH;
  2. lines without a pinned version -> LOW lead (not reproducible);
  3. pins without `--hash=` on the same line -> LOW lead (a pin without a
     hash = blind trust in the registry). Documented limitation:
     pip-compile-style multi-line hashes are NOT parsed — files in that style
     can produce false "no hash" leads (a known false-positive LOW,
     recorded in meta).

Fail-closed: missing input file = exit 2 (no findings); missing blocklist
= an audit row + the poisoned check is skipped (not a clean
claim). Line formats: pypi `name==ver` / `name` / `name[extra]==ver`;
npm `name@ver` / `@scope/name@ver`.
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

BLOCKLIST_PATH = ROOT / "assets" / "intel" / "poisoned-packages.json"
_RE_WS = re.compile(r"\s+")


def load_blocklist(path: Path | None = None) -> tuple[list[dict], list[dict]]:
    """Curated blocklist -> (valid_entries, denied). Fail-closed:
    entries without ecosystem/package/versions/source_url are denied."""
    path = path or BLOCKLIST_PATH
    valid: list[dict] = []
    rejected: list[dict] = []
    if not path.exists():
        return valid, [{"error": f"blocklist not found: {path}"}]
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return valid, [{"error": "blocklist could not be parsed"}]
    for e in doc.get("entries", []) or []:
        if not (e.get("ecosystem") and e.get("package")
                and e.get("versions") and e.get("source_url")):
            rejected.append(e)
            continue
        valid.append({
            "ecosystem": str(e["ecosystem"]).lower(),
            # npm scoped "@scope/name" — the leading @ is stripped, matching the
            # line parser (rpartition("@") + lstrip("@")).
            "package": str(e["package"]).lower().lstrip("@"),
            "versions": [str(v) for v in e["versions"]],
            "campaign": str(e.get("campaign") or ""),
            "note": str(e.get("note") or ""),
            "source_url": str(e["source_url"]),
        })
    return valid, rejected


def parse_line(raw: str, ecosystem: str) -> dict | None:
    """One dependency line -> {package, version|None, hash: bool}.
    Comment/empty lines = None (skipped)."""
    line = raw.strip()
    if not line or line.startswith(("#", "-", "//")):
        return None
    has_hash = "--hash=" in line
    line = line.split("--hash=")[0].strip()
    line = _RE_WS.sub(" ", line)
    if ecosystem == "npm":
        # @scope/name@1.2.3 | name@1.2.3 | name
        pkg, _, ver = line.rpartition("@")
        if not pkg:
            return {"package": line.lstrip("@"), "version": None,
                    "hash": has_hash}
        return {"package": pkg.lstrip("@"), "version": ver or None,
                "hash": has_hash}
    # pypi: name[extra]==1.2.3 | name | name>=1.0
    m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?(?:==|>=|<=|~=)\s*"
                 r"([A-Za-z0-9_.\-]+)$", line)
    if m:
        return {"package": m.group(1).lower(), "version": m.group(2),
                "hash": has_hash}
    m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?$", line)
    if m:
        return {"package": m.group(1).lower(), "version": None,
                "hash": has_hash}
    return None


def check(content: str, ecosystem: str,
          blocklist: list[dict]) -> tuple[list[dict], dict]:
    """Pure: file content + blocklist -> contract (rows, meta).
    Maximum verdict L1 (lead) on every path."""
    rows: list[dict] = []
    n_pkg = n_poisoned = n_unpinned = n_nohash = 0
    for i, raw in enumerate(content.splitlines(), start=1):
        parsed = parse_line(raw, ecosystem)
        if parsed is None:
            continue
        n_pkg += 1
        pkg, ver = parsed["package"], parsed["version"]
        if ver is None:
            n_unpinned += 1
            rows.append(make_finding(
                tool="supplychain-check",
                title=f"Unpinned dependency: {pkg} (line {i})",
                severity="low",
                description=f"'{pkg}' has no version pin — the build is not "
                            "reproducible and automatically accepts ANY "
                            "NEW release (the 2026 supply chain attack "
                            "pattern: poisoned new releases appear WITHIN hours "
                            "of the incident).",
                recommendation="Pin an explicit version + hash "
                               "(pip-compile / npm lockfile).",
                target_url=f"file:{ecosystem}:{pkg}",
                evidence_kind="file-manifest", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "SUPPLY-CHAIN", "safety_class":
                       "read-only", "line": i, "package": pkg}))
            continue
        hit = next((b for b in blocklist
                    if b["ecosystem"] == ecosystem
                    and (b["package"] == pkg
                         or pkg.endswith("/" + b["package"]))
                    and ver in b["versions"]), None)
        if hit:
            n_poisoned += 1
            rows.append(make_finding(
                tool="supplychain-check",
                title=f"POISONED PACKAGE: {pkg}=={ver} ({hit['campaign']})",
                severity="high",
                description=f"(ecosystem, package, version) hits the "
                            f"curated blocklist: {hit['note'][:220]}. "
                            "Do NOT build/deploy with this version; "
                            "check hosts + credentials that touched "
                            "that version.",
                recommendation=f"Check the advisory: {hit['source_url'][:160]}"
                               " — move to a clean version, rotate "
                               "CI/registry credentials.",
                target_url=f"file:{ecosystem}:{pkg}",
                evidence_kind="file-manifest", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "SUPPLY-CHAIN", "safety_class":
                       "read-only", "line": i, "package": pkg,
                       "version": ver, "campaign": hit["campaign"],
                       "source_url": hit["source_url"]}))
        if not parsed["hash"]:
            n_nohash += 1
            rows.append(make_finding(
                tool="supplychain-check",
                title=f"Pin without a hash: {pkg}=={ver} (line {i})",
                severity="low",
                description=f"'{pkg}=={ver}' has no --hash= on the same "
                            "line — blind trust in the "
                            "registry. (Limitation: pip-compile-style multi-line "
                            "hashes are not parsed — files in that style "
                            "can produce this lead falsely.)",
                recommendation="Pin + hash (pip-compile --generate-hashes"
                               " / npm lockfile integrity).",
                target_url=f"file:{ecosystem}:{pkg}",
                evidence_kind="file-manifest", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=1,
                extra={"category": "SUPPLY-CHAIN", "safety_class":
                       "read-only", "line": i, "package": pkg,
                       "version": ver}))
    meta = {"packages": n_pkg, "poisoned": n_poisoned,
            "unpinned": n_unpinned, "no_hash": n_nohash,
            "blocklist_entries": len(blocklist),
            "known_limitation": "pip-compile multi-line hashes are not "
                                "parsed"}
    return rows, meta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="file pin (requirements.txt / package list)")
    ap.add_argument("--ecosystem", choices=["pypi", "npm"],
                    default="pypi")
    ap.add_argument("--out", default="findings/supplychain.json")
    args = ap.parse_args()
    p = Path(args.file)
    if not p.exists():
        print(f"supplychain-check: file not found: {p} (exit 2, "
              "fail-closed)", file=sys.stderr)
        return 2
    blocklist, rejected = load_blocklist()
    rows, meta = check(p.read_text(encoding="utf-8", errors="replace"),
                       args.ecosystem, blocklist)
    if rejected:
        rows.append(make_finding(
            tool="supplychain-check",
            title=f"Blocklist: {len(rejected)} entries denied "
                  "fail-closed",
            severity="medium",
            description="Blocklist entries without "
                        "ecosystem/package/versions/source_url are NOT "
                        "used (anti-fabrication).",
            recommendation="Complete the required blocklist entry fields.",
            target_url="intel:poisoned-packages",
            evidence_kind="file-manifest", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "SUPPLY-CHAIN", "safety_class":
                   "read-only", "rejected": True}))
    write_findings(args.out, rows,
                   {**meta, "run": "supplychain-check",
                    "safety_class": "read-only", "requests": 0,
                    "ecosystem": args.ecosystem, "input": str(p)})
    print(f"supplychain-check: packages={meta['packages']} "
          f"poisoned={meta['poisoned']} unpinned={meta['unpinned']} "
          f"no-hash={meta['no_hash']} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
