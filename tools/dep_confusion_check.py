"""[SAFETY: read-only] dep_confusion_check — detects dependency
confusion / namespace attack risk from manifests & registry configuration.

Checks (offline, ZERO network by default):
  npm   — package.json: @scope dependency without a
          '@scope:registry=' mapping in .npmrc  -> HIGH (falls back to public);
          internal names (--internal) unscoped in deps -> HIGH;
          package-lock.json/yarn.lock: mixed 'resolved' hosts -> MEDIUM.
  pip   — requirements.txt: '--index-url' + '--extra-index-url' together
          -> MEDIUM (resolution may pick the public index); internal names
          from --internal not pinned in a multi-index file -> HIGH.
  NuGet — NuGet.config: >= 2 <packageSources> without <packageSourceMapping>
          -> HIGH (feeds chosen in order, no per-package mapping).

--internal FILE: list of internal package names (one per line, '#'
comments). Without this list, name-specific checks are skipped (offline there is
no way to tell internal names from public ones — fail-closed, it does not
claim safe).

--verify-registry (OPT-IN, network): internal names are checked against the public
registries (registry.npmjs.org / pypi.org) — 1 GET per name. Not found
= not yet claimed (lead raised to HIGH with details). Network failure =
recorded 'unverified' — NOT treated as safe (fail-closed).

Exit: 0 = files parsed (leads still reported); 1 = --fail-on gate
reached (default --fail-on HIGH); 2 = input error (file missing/broken).

Usage:
  python tools/dep_confusion_check.py --file package.json --file .npmrc
  python tools/dep_confusion_check.py --file requirements.txt \
      --internal internal-names.txt --verify-registry --out dc.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

SCHEMA = "secai.dep-confusion-check/1"
UA = "secai-dep-confusion-check/1 (read-only; authorized lab use)"
NPM_DEFAULT_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com"}
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


class InputError(Exception):
    """Input file cannot be parsed — fail-closed: exit 2."""


class Lead:
    """One configuration risk finding (not proof of exploitation)."""

    def __init__(self, severity: str, ecosystem: str, file: str,
                 detail: str, recommendation: str, line: int | None = None,
                 package: str | None = None) -> None:
        self.lead = {
            "severity": severity, "ecosystem": ecosystem, "file": file,
            "line": line, "package": package, "detail": detail,
            "recommendation": recommendation,
        }


def _read_lines(path: Path) -> "tuple[list[str] | None, str | None]":
    try:
        return path.read_text(encoding="utf-8",
                              errors="strict").splitlines(), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"cannot be read: {exc}"


# --- npm ----------------------------------------------------------------

def load_internal_names(path: Path) -> dict[str, list[str]]:
    """--internal -> {'npm': [...], 'pypi': [...]}. Lines 'npm:x' /
    'pypi:x' are explicit; bare names go to both (checked in the
    relevant ecosystem of the manifest)."""
    lines, err = _read_lines(path)
    if err:
        raise InputError(f"{path}: {err}")
    out = {"npm": [], "pypi": []}
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.lower().startswith("npm:"):
            out["npm"].append(s[4:].strip())
        elif s.lower().startswith("pypi:"):
            out["pypi"].append(s[5:].strip())
        else:
            out["npm"].append(s)
            out["pypi"].append(s)
    return out


def check_npm_package_json(path: Path, leads: list[Lead],
                           internal: dict[str, list[str]]) -> dict:
    """Collect dep names + scopes; flag scopes without an .npmrc mapping
    and unscoped internal names."""
    info: dict = {"scopes": set(), "unscoped": set(), "raw": None}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"{path}: package.json cannot be parsed: {exc}")
    info["raw"] = doc
    for section in ("dependencies", "devDependencies",
                    "optionalDependencies"):
        deps = doc.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name in deps:
            if name.startswith("@") and "/" in name:
                info["scopes"].add(name[1:].split("/", 1)[0])
            else:
                info["unscoped"].add(name)
    # scopes without a mapping are flagged later in check_npmrc (needs .npmrc)
    for name in sorted(internal.get("npm", [])):
        if name in info["unscoped"]:
            leads.append(Lead(
                "HIGH", "npm", str(path), package=name,
                detail=(f"internal name '{name}' unscoped in "
                        "package.json — if npm is configured with the "
                        "public default registry, this name can be "
                        "claimed by an attacker (dependency confusion)"),
                recommendation=("scope internal packages "
                                "(@corp/name) AND map "
                                "'@corp:registry=<private>' in .npmrc")))
    return info


def check_npmrc(path: Path, leads: list[Lead],
                pkg_info: dict) -> None:
    """@scopes used by package.json must be mapped exclusively."""
    lines, err = _read_lines(path)
    if err:
        raise InputError(f"{path}: .npmrc cannot be read: {err}")
    mapped: set[str] = set()
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        m = re.match(r"^@([^:]+):registry\s*=", s)
        if m:
            mapped.add(m.group(1))
    for scope in sorted(pkg_info.get("scopes", set())):
        if scope not in mapped:
            leads.append(Lead(
                "HIGH", "npm", str(path), package=f"@{scope}",
                detail=(f"scope '@{scope}' used in the manifest but "
                        "there is no '@scope:registry=' mapping — "
                        "installation can fall through to the public registry"),
                recommendation=("map '@scope:registry=' to the "
                                "private registry + 'always-auth=true'")))
    # private default registry WITHOUT always-auth -> LOW (token not sent)
    default_reg = None
    for raw in lines:
        m = re.match(r"^registry\s*=\s*(\S+)", raw.strip())
        if m:
            default_reg = m.group(1)
    if default_reg and "npmjs.org" not in default_reg:
        has_auth = any(re.match(r"^always-auth\s*=\s*true", l.strip())
                       for l in lines)
        if not has_auth:
            leads.append(Lead(
                "LOW", "npm", str(path),
                detail=("default registry is not npmjs.org but "
                        "'always-auth' is not true"),
                recommendation=("set 'always-auth=true' so credentials "
                                "are consistently sent to the private registry")))


def _host_of(url: str) -> str | None:
    m = re.match(r"^https?://([^/]+)/", url or "")
    return m.group(1) if m else None


def check_npm_lock(path: Path, leads: list[Lead]) -> None:
    """package-lock.json: 'resolved' sources mixed public vs other."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"{path}: lockfile cannot be parsed: {exc}")
    packages = doc.get("packages") or {}
    hosts: dict[str, list[str]] = {}
    for name, meta in packages.items():
        url = (meta or {}).get("resolved") or ""
        h = _host_of(url)
        if h:
            hosts.setdefault(h, []).append(name)
    non_default = [h for h in hosts if h not in NPM_DEFAULT_HOSTS]
    if non_default and any(h in NPM_DEFAULT_HOSTS for h in hosts):
        leads.append(Lead(
            "MEDIUM", "npm", str(path),
            detail=("lockfile mixes the public registry and "
                    f"non-public ones: {','.join(sorted(non_default)[:5])}"
                    + ("..." if len(non_default) > 5 else "")),
            recommendation=("make sure every internal package resolves "
                            "EXCLUSIVELY from the private registry; review "
                            "unusual resolved URLs")))


def check_yarn_lock(path: Path, leads: list[Lead]) -> None:
    lines, err = _read_lines(path)
    if err:
        raise InputError(f"{path}: yarn.lock cannot be read: {err}")
    hosts: set[str] = set()
    for raw in lines:
        m = re.search(r'resolved\s+"https?://([^/]+)/', raw)
        if m:
            hosts.add(m.group(1))
    non_default = [h for h in hosts if h not in NPM_DEFAULT_HOSTS]
    if non_default and any(h in NPM_DEFAULT_HOSTS for h in hosts):
        leads.append(Lead(
            "MEDIUM", "npm", str(path),
            detail=("yarn.lock mixes the public registry and "
                    f"non-public ones: {','.join(sorted(non_default)[:5])}"),
            recommendation=("make sure internal packages resolve "
                            "exclusively from the private registry")))


# --- pip ----------------------------------------------------------------

def check_requirements(path: Path, leads: list[Lead],
                       internal: dict[str, list[str]]) -> None:
    lines, err = _read_lines(path)
    if err:
        raise InputError(f"{path}: requirements cannot be read: {err}")
    index_urls: list[tuple[int, str]] = []
    extra_urls: list[tuple[int, str]] = []
    unpinned: list[str] = []
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(?:--index-url|-i)\s+(\S+)", s)
        if m:
            index_urls.append((i, m.group(1)))
            continue
        m = re.match(r"^--extra-index-url\s+(\S+)", s)
        if m:
            extra_urls.append((i, m.group(1)))
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", s)
        if m and not s.startswith("-"):
            name = m.group(1).lower().replace("_", "-")
            if not re.search(r"[=~<>!]\s*\d|@\s*\S", s):
                unpinned.append(name)
    if index_urls and extra_urls:
        leads.append(Lead(
            "MEDIUM", "pypi", str(path), line=extra_urls[0][0],
            detail=("--extra-index-url used together with --index-url — "
                    "pip resolves packages from ALL indexes; the highest "
                    "version on the public index can win"),
            recommendation=("avoid multiple indexes; if required, pin "
                            "==version + --hash for internal packages")))
        internal_set = {n.lower().replace("_", "-")
                        for n in internal.get("pypi", [])}
        for name in unpinned:
            if name in internal_set:
                leads.append(Lead(
                    "HIGH", "pypi", str(path), package=name,
                    detail=(f"internal name '{name}' not pinned in "
                            "a multi-index file — this name can be "
                            "contested on the public index with "
                            "a higher version"),
                    recommendation=("pin version + hash, or move "
                                    "to a single private index")))


# --- NuGet --------------------------------------------------------------

def check_nuget_config(path: Path, leads: list[Lead]) -> None:
    try:
        root = ET.parse(str(path)).getroot()
    except (OSError, ET.ParseError) as exc:
        raise InputError(f"{path}: NuGet.config cannot be parsed: {exc}")
    sources = []
    for el in root.iter():
        tag = el.tag.lower()
        if tag.endswith("add") and el.get("value"):
            # <packageSources><add key=... value=... /></packageSources>
            sources.append((el.get("key") or "?", el.get("value") or ""))
    has_mapping = any(el.tag.lower().endswith("packagesourcemapping")
                      for el in root.iter())
    if len(sources) >= 2 and not has_mapping:
        names = ",".join(k for k, _ in sources[:5])
        leads.append(Lead(
            "HIGH", "nuget", str(path),
            detail=(f"{len(sources)} feeds without <packageSourceMapping>: "
                    f"{names} — NuGet picks feeds in order; an internal "
                    "package in the first feed can be 'captured' by a later "
                    "public feed"),
            recommendation=("add a <packageSourceMapping> that "
                            "maps internal packages exclusively to the "
                            "private feed")))


# --- registry verification (opt-in) ---------------------------------------

def http_get_status(url: str, timeout: float = 10.0) -> int | None:
    """1 GET — return the HTTP status; None = network failure
    (fail-closed: None is NOT interpreted as 'safe')."""
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (urllib.error.URLError, OSError, ValueError):
        return None


def verify_registry_claim(name: str, ecosystem: str) -> str:
    """'claimed' | 'unclaimed' | 'unverified' (fail-closed)."""
    if ecosystem == "npm":
        url = f"https://registry.npmjs.org/{urllib.request.quote(name)}"
    elif ecosystem == "pypi":
        url = (f"https://pypi.org/pypi/"
               f"{urllib.request.quote(name)}/json")
    else:
        return "unverified"
    status = http_get_status(url)
    if status == 200:
        return "claimed"
    if status == 404:
        return "unclaimed"
    return "unverified"


# --- driver ---------------------------------------------------------------

def _ecosystem_of(path: Path) -> str | None:
    n = path.name.lower()
    if n in ("package.json",):
        return "npm-json"
    if n in ("package-lock.json",):
        return "npm-lock"
    if n in ("yarn.lock",):
        return "yarn-lock"
    if n in (".npmrc",):
        return "npmrc"
    if n.startswith("requirements") and n.endswith(".txt"):
        return "pypi"
    if n in ("nuget.config", "nuget.config.xml"):
        return "nuget"
    return None


def run_checks(files: list[Path],
               internal_path: Path | None,
               verify: bool) -> "tuple[list[Lead], list[dict]]":
    leads: list[Lead] = []
    notes: list[dict] = []
    internal: dict[str, list[str]] = {"npm": [], "pypi": []}
    if internal_path is not None:
        internal = load_internal_names(internal_path)
    pkg_info: dict = {}
    npmrc_seen = False
    for path in files:
        eco = _ecosystem_of(path)
        if eco is None:
            notes.append({"file": str(path),
                          "note": "unknown format — skipped"})
            continue
        if eco == "npm-json":
            pkg_info = check_npm_package_json(path, leads, internal)
        elif eco == "npmrc":
            npmrc_seen = True
            check_npmrc(path, leads, pkg_info or {"scopes": set()})
        elif eco == "npm-lock":
            check_npm_lock(path, leads)
        elif eco == "yarn-lock":
            check_yarn_lock(path, leads)
        elif eco == "pypi":
            check_requirements(path, leads, internal)
        elif eco == "nuget":
            check_nuget_config(path, leads)

    # the manifest uses @scope but no .npmrc was given at all:
    # the mapping cannot be confirmed (may be in a global config) — MEDIUM,
    # not HIGH (zero-FP: does not claim it is definitely vulnerable)
    if pkg_info.get("scopes") and not npmrc_seen:
        for scope in sorted(pkg_info["scopes"]):
            leads.append(Lead(
                "MEDIUM", "npm", "input", package=f"@{scope}",
                detail=(f"scope '@{scope}' used in the manifest but "
                        ".npmrc is not in the input — registry mapping "
                        "cannot be verified offline"),
                recommendation=("include the project .npmrc in --file "
                                "so the '@scope:registry=' mapping "
                                "is checked")))

    if verify:
        seen: set[tuple[str, str]] = set()
        for lead in [l.lead for l in leads]:
            name, eco = lead.get("package"), lead["ecosystem"]
            if not name or eco not in ("npm", "pypi"):
                continue
            if eco == "npm" and name.startswith("@"):
                # scoped name: public claims are not checked the same way
                notes.append({"file": lead["file"], "package": name,
                              "note": "scoped name — public claim "
                                      "verification skipped"})
                continue
            key = (name, eco)
            if key in seen:
                continue
            seen.add(key)
            status = verify_registry_claim(name, eco)
            if status == "unclaimed":
                lead["severity"] = "HIGH"
                lead["detail"] += (
                    " — VERIFIED: name NOT claimed in the public "
                    "registry, directly contestable")
            elif status == "unverified":
                notes.append({
                    "file": lead["file"], "package": name,
                    "note": ("registry verification failed — the claim is "
                             "NOT treated as safe (fail-closed)")})
            else:
                notes.append({"file": lead["file"], "package": name,
                              "note": "claimed in the public registry"})
    return leads, notes


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Detect dependency confusion risk from "
                    "manifests/registry configuration — read-only, "
                    "zero network (except --verify-registry).")
    ap.add_argument("--file", action="append", default=[],
                    help="manifest/configuration (repeatable): "
                         "package.json, .npmrc, package-lock.json, "
                         "yarn.lock, requirements*.txt, NuGet.config")
    ap.add_argument("--internal",
                    help="file of internal package names (one per line; "
                         "explicit 'npm:'/'pypi:' option)")
    ap.add_argument("--verify-registry", action="store_true",
                    help="network OPT-IN: check internal name claims in the "
                         "public registries (1 GET per name)")
    ap.add_argument("--fail-on", default="HIGH",
                    choices=["INFO", "LOW", "MEDIUM", "HIGH", "NONE"],
                    help="exit-1 gate when the severity is reached "
                         "(default HIGH; NONE = never)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    if not args.file:
        print("ERROR: --file required (at least one manifest/configuration)",
              file=sys.stderr)
        return 2
    files = [Path(f) for f in args.file]
    missing = [f for f in files if not f.is_file()]
    if missing:
        for f in missing:
            print(f"ERROR: file not found: {f}", file=sys.stderr)
        return 2

    internal_path = Path(args.internal) if args.internal else None
    if internal_path is not None and not internal_path.is_file():
        print(f"ERROR: --internal does not exist: {internal_path}",
              file=sys.stderr)
        return 2
    try:
        leads, notes = run_checks(files, internal_path,
                                  args.verify_registry)
    except InputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    lead_dicts = [l.lead for l in leads]
    summary = {sev: sum(1 for d in lead_dicts
                        if d["severity"] == sev)
               for sev in ("HIGH", "MEDIUM", "LOW", "INFO")}
    out = {"schema": SCHEMA, "files": [str(f) for f in files],
           "internal": str(internal_path) if internal_path else None,
           "verify_registry": args.verify_registry, "leads": lead_dicts,
           "notes": notes, "summary": summary}
    text = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)

    if args.fail_on == "NONE":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[d["severity"]] >= threshold
           for d in lead_dicts):
        print(f"GATE FAILED: there are leads >= {args.fail_on}",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
