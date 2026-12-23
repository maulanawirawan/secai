"""[SAFETY: read-only] sbom_gen — builds a CycloneDX 1.6 SBOM from lockfiles
and checks the lockfiles for tampering shapes and licences. NO network.

Niche vs existing code: dependency_cve matches versions with known flaws and
supplychain_check compares a list of poisoned packages. This tool writes the
SBOM those steps need, and looks at where each package comes from.

Inputs (repeatable):
  --lock FILE   package-lock.json (v2, v3), yarn.lock, pnpm-lock.yaml,
                requirements*.txt, poetry.lock, uv.lock, Cargo.lock, go.sum,
                composer.lock
  --site-packages DIR   installed Python packages with their licences
Output: --sbom FILE (CycloneDX JSON, sorted, without a time stamp, so the same
input gives the same file).

Checks:
  resolved-name-mismatch (high)    the download URL belongs to another package
  insecure-source        (high)    download over http://
  unknown-registry       (medium)  another host than the usual registry; add
                                   your own mirror with --registry
  not-from-registry      (medium)  a Git or direct URL instead of a release
  missing-hash           (medium)  nothing pins the content
  weak-hash              (low)     only SHA-1 or MD5
  licence-denied (high) / licence-unknown (low)  with --deny-licence PATTERN

An SBOM lists what the lockfile says, not what was installed. Licences come
from the lockfile or package metadata, not from reading the licence text.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _miniyaml import YamlError, load  # noqa: E402
from _triage import InputError, finding, load_json, read_text, run  # noqa: E402

SCHEMA = "secai.sbom-gen/1"
REGISTRIES = {"npm": {"registry.npmjs.org", "registry.yarnpkg.com", "npm.jsr.io"}, "pypi": {"files.pythonhosted.org", "pypi.org"}}
ALG = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
SPDX = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "MPL-2.0", "Unlicense", "CC0-1.0", "Python-2.0", "Zlib",
        "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
        "LGPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "EPL-2.0", "BlueOak-1.0.0", "CC-BY-4.0", "WTFPL", "PSF-2.0"}


def _pkg(eco, name, version, url="", hashes=None, licence="", local=False, git=False, expect_hash=True) -> dict:
    return {"eco": eco, "name": name, "version": str(version), "url": url, "hashes": hashes or [], "licence": licence,
            "local": local, "git": git, "expect_hash": expect_hash}


def _sri(text: str) -> list[tuple[str, str]]:
    out = []
    for part in (text or "").split():
        alg, _, val = part.partition("-")
        if alg in ALG:
            try:
                out.append((alg, base64.b64decode(val.split("?")[0] + "=" * (-len(val) % 4)).hex()))
            except (binascii.Error, ValueError):
                out.append((alg, ""))
    return out


def _is_git(url: str) -> bool:
    return bool(re.match(r"(git[+:@]|github:|gitlab:|bitbucket:)|.*\.git(#|$)", url or ""))


def npm_lock(doc: dict) -> list[dict]:
    pk = doc.get("packages")
    if not isinstance(pk, dict):
        raise InputError("package-lock.json without `packages`; version 2 or 3 is needed (npm 7 or later writes it)")
    out = []
    for path, e in pk.items():
        if not path or not isinstance(e, dict) or e.get("link"):
            continue
        local = "node_modules/" not in path
        name = e.get("name") or path.rsplit("node_modules/", 1)[-1]
        url = str(e.get("resolved") or "")
        out.append(_pkg("npm", name, e.get("version", ""), url, _sri(e.get("integrity")),
                        e.get("license") if isinstance(e.get("license"), str) else "", local or url.startswith("file:"),
                        _is_git(url), not e.get("inBundle")))
    return out


def _split_at(spec: str) -> tuple[str, str]:
    i = spec.rfind("@")
    return (spec[:i], spec[i + 1:]) if i > 0 else (spec, "")


def yarn_lock(text: str) -> list[dict]:
    out = []
    if "__metadata:" in text:
        for key, e in load(text).items():
            if key == "__metadata" or not isinstance(e, dict):
                continue
            name, ref = _split_at(str(e.get("resolution", "")).split("#")[0]) if "@npm:" not in str(e.get("resolution")) \
                else str(e["resolution"]).split("@npm:")[:2]
            local = "workspace:" in str(e.get("resolution"))
            out.append(_pkg("npm", name, e.get("version", ref), hashes=[("sha512", str(e["checksum"]).rpartition("/")[2])]
                            if re.fullmatch(r"(\w+/)?[0-9a-f]{128}", str(e.get("checksum"))) else [], local=local,
                            git=_is_git(str(e.get("resolution")))))
        return out
    for block in re.split(r"\n(?=\S)", text):
        head, _, body = block.partition("\n")
        if not head.rstrip().endswith(":") or head.startswith("#"):
            continue
        spec = head.rstrip()[:-1].split(",")[0].strip().strip('"')
        name, rng = _split_at(spec)
        alias = re.search(r'@npm:((?:@[^/@"]+/)?[^@",]+)', head)
        if alias:  # "left@npm:real@1.0": the package behind the alias counts
            name = alias.group(1)

        def field(k):
            m = re.search(rf'^\s+{k} "?([^"\n]+)"?', body, re.M)
            return m.group(1).strip() if m else ""
        url = field("resolved")
        out.append(_pkg("npm", name, field("version"), url.split("#")[0], _sri(field("integrity")), git=_is_git(url or rng),
                        local=rng.startswith(("file:", "link:"))))
    return out


def pnpm_lock(text: str) -> list[dict]:
    doc = load(text)
    out = []
    for key, e in ((doc or {}).get("packages") or {}).items():
        k = re.sub(r"\(.*$", "", key.lstrip("/"))
        name, ver = _split_at(k)
        if not ver and "/" in k:
            name, _, ver = k.rpartition("/")
        res = (e or {}).get("resolution") or {}
        url = str(res.get("tarball") or res.get("repo") or "")
        out.append(_pkg("npm", name, ver, url, _sri(res.get("integrity")), git="repo" in res or _is_git(url), local="directory" in res))
    return out


def requirements(text: str) -> list[dict]:
    out = []
    for ln in re.sub(r"\\\r?\n", " ", text).splitlines():
        ln = re.sub(r"(^|\s)#.*$", "", ln).strip()
        if not ln or ln.startswith("-"):
            continue
        hashes = re.findall(r"--hash=(\w+):([0-9a-fA-F]+)", ln)
        m = re.match(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s;,]+)", ln)
        u = re.match(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*@\s*(\S+)", ln)
        if m:
            out.append(_pkg("pypi", m.group(1), m.group(2), hashes=hashes))
        elif u:
            out.append(_pkg("pypi", u.group(1), "", u.group(2), hashes, git=_is_git(u.group(2))))
        else:
            n = re.match(r"[A-Za-z0-9][\w.-]*", ln)
            if n:
                out.append(_pkg("pypi", n.group(0), "", hashes=hashes))
    return out


def toml_packages(text: str, eco: str) -> list[dict]:
    """The regular [[package]] tables of poetry.lock, uv.lock and Cargo.lock."""
    out = []
    for block in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        own = re.split(r"^\[(?!\[?\s*\{)", block, flags=re.M)[0]

        def field(k):
            m = re.search(rf'^{k}\s*=\s*"([^"]*)"', own, re.M)
            return m.group(1) if m else ""
        src = field("source") if eco == "cargo" else ""
        st = re.search(r"^source\s*=\s*\{([^}]*)\}", own, re.M) if eco == "pypi" else None
        src = src or (st.group(1) if st else "")
        if eco == "pypi" and re.search(r'^type\s*=\s*"git"', block, re.M):
            src = "git+"
        chk = field("checksum")
        hashes = [("sha256", chk)] if chk else [(a, h) for a, h in re.findall(r'"(sha\d+|md5):([0-9a-f]+)"', block)]
        local = (eco == "cargo" and not src) or bool(re.search(r"\b(editable|virtual|directory|path)\s*=", src))
        out.append(_pkg(eco, field("name"), field("version"), hashes=sorted(set(hashes)), local=local,
                        git=src.startswith("git+") or bool(re.search(r"\bgit\s*=", src))))
    return out


def go_sum(text: str) -> list[dict]:
    seen: dict = {}
    for ln in text.splitlines():
        f = ln.split()
        if len(f) == 3 and not f[1].endswith("/go.mod"):
            seen[(f[0], f[1])] = f[2]
    return [_pkg("golang", n, v, hashes=[("h1", h)]) for (n, v), h in seen.items()]


def composer_lock(doc: dict) -> list[dict]:
    out = []
    for e in (doc.get("packages") or []) + (doc.get("packages-dev") or []):
        d = e.get("dist") or {}
        lic = e.get("license")
        out.append(_pkg("composer", e.get("name", ""), e.get("version", ""), str(d.get("url") or ""),
                        [("sha1", d["shasum"])] if d.get("shasum") else [], " OR ".join(lic) if isinstance(lic, list) else lic or "",
                        expect_hash=False))
    return out


def site_packages(root: Path) -> list[dict]:
    out = []
    for m in sorted(root.glob("*.dist-info/METADATA")):
        head = m.read_text(encoding="utf-8", errors="replace").split("\n\n")[0]
        f = {}
        for k, v in re.findall(r"^([A-Za-z-]+): (.*)$", head, re.M):
            f.setdefault(k.lower(), []).append(v.strip())
        lic = (f.get("license-expression") or [""])[0] or next(
            (c.split("::")[-1].strip() for c in f.get("classifier", []) if c.startswith("License ::") and c.count("::") > 1), "") or \
            (f.get("license") or [""])[0][:60]
        out.append(_pkg("pypi", (f.get("name") or ["?"])[0], (f.get("version") or [""])[0], licence=lic, expect_hash=False))
    if not out:
        raise InputError(f"no *.dist-info in {root}")
    return out


def read_lock(path: str) -> list[dict]:
    n = Path(path).name.lower()
    try:
        if n in ("package-lock.json", "npm-shrinkwrap.json"):
            out = npm_lock(load_json(path))
        elif n == "yarn.lock":
            out = yarn_lock(read_text(path))
        elif n.startswith("pnpm-lock"):
            out = pnpm_lock(read_text(path))
        elif n in ("poetry.lock", "uv.lock"):
            out = toml_packages(read_text(path), "pypi")
        elif n == "cargo.lock":
            out = toml_packages(read_text(path), "cargo")
        elif n == "go.sum":
            out = go_sum(read_text(path))
        elif n == "composer.lock":
            out = composer_lock(load_json(path))
        elif re.match(r"(requirements|constraints).*\.txt$", n):
            out = requirements(read_text(path))
        else:
            raise InputError(f"unknown lockfile name: {Path(path).name}")
    except YamlError as exc:
        raise InputError(f"{path}: {exc}") from exc
    if not out:
        raise InputError(f"no packages found in {path}")
    return [{**p, "file": Path(path).name} for p in out]


def check(pkgs: list[dict], registries: set[str], deny: list[str]) -> list[dict]:
    out = []
    for p in pkgs:
        who = f"{p['file']}: {p['name']} {p['version']}".strip()

        def add(c, sev, msg):
            out.append(finding(c, sev, f"{who}: {msg}", package=p["name"]))
        if p["local"]:
            continue
        u = urllib.parse.urlsplit(p["url"]) if "://" in p["url"] else None
        if p["git"]:
            add("not-from-registry", "medium", f"comes from {p['url'] or 'a Git repository'}")
        elif u:
            if u.scheme == "http":
                add("insecure-source", "high", f"downloaded over {p['url']}")
            known = REGISTRIES.get(p["eco"], set()) | registries
            if p["eco"] in REGISTRIES and u.hostname not in known:
                add("unknown-registry", "medium", f"downloaded from {u.hostname}")
            if p["eco"] == "npm" and "/-/" in u.path:
                seg = urllib.parse.unquote(u.path.split("/-/")[0]).split("/")
                got = "/".join(seg[-2:]) if len(seg) > 1 and seg[-2].startswith("@") else seg[-1]
                if got.lower() != p["name"].lower():
                    add("resolved-name-mismatch", "high", f"the download URL is for {got}")
        if p["expect_hash"] and not p["git"]:
            if not p["hashes"]:
                add("missing-hash", "medium", "no hash pins the content")
            elif all(a in ("sha1", "md5") for a, _ in p["hashes"]):
                add("weak-hash", "low", "only a SHA-1 or MD5 hash")
        if deny and p["licence"] and any(fnmatch.fnmatch(x, d) for d in deny for x in re.split(r"\s+(?:OR|AND)\s+|[()]", p["licence"]) if x):
            choice = " OR " in p["licence"] and not all(any(fnmatch.fnmatch(x, d) for d in deny)
                                                         for x in re.split(r"\s+OR\s+|[()]", p["licence"]) if x)
            if not choice:
                add("licence-denied", "high", f"licence {p['licence']}")
    unknown = sorted({p["name"] for p in pkgs if not p["licence"] and not p["local"]})
    if deny and unknown:
        out.append(finding("licence-unknown", "low", f"{len(unknown)} package(s) without licence information, for example {', '.join(unknown[:5])}"))
    return out


def purl(p: dict) -> str:
    name = p["name"]
    if p["eco"] == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    q = "/".join(urllib.parse.quote(x, safe="") for x in name.split("/"))
    return f"pkg:{p['eco']}/{q}" + (f"@{urllib.parse.quote(p['version'], safe='')}" if p["version"] else "")


def sbom(pkgs: list[dict]) -> dict:
    comps = {}
    for p in pkgs:
        ref = purl(p)
        c = {"type": "library", "bom-ref": ref, "name": p["name"], "version": p["version"], "purl": ref}
        hs = [{"alg": ALG[a], "content": h.lower()} for a, h in p["hashes"] if a in ALG and re.fullmatch(r"[0-9a-fA-F]{32,128}", h)]
        if hs:
            c["hashes"] = hs[:1] if p["eco"] == "npm" else hs
        if p["licence"]:
            lic = p["licence"]
            c["licenses"] = [{"license": {"id": lic}}] if lic in SPDX else [{"expression": lic}] if re.search(r" (OR|AND|WITH) ", lic) \
                else [{"license": {"name": lic}}]
        if p["url"] and "://" in p["url"]:
            c["externalReferences"] = [{"type": "distribution", "url": p["url"]}]
        comps.setdefault(ref, c)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "secai sbom_gen"}]}},
            "components": [comps[k] for k in sorted(comps)]}


def collect(args):
    if not args.lock and not args.site_packages:
        raise InputError("need --lock or --site-packages")
    pkgs = [p for f in args.lock for p in read_lock(f)]
    for d in args.site_packages:
        pkgs += [{**p, "file": "site-packages"} for p in site_packages(Path(d))]
    bom = sbom(pkgs)
    if args.sbom:
        Path(args.sbom).write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    loose = sum(1 for p in pkgs if not p["version"])
    notes = [f"{loose} entry(ies) have no exact version; the SBOM is incomplete for them"] if loose else []
    return check(pkgs, set(args.registry), args.deny_licence), {"components": len(bom["components"]), "files": len(args.lock)}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--lock", action="append", default=[], help="lockfile (repeatable)")
        ap.add_argument("--site-packages", action="append", default=[], help="directory with installed Python packages (repeatable)")
        ap.add_argument("--sbom", help="write the CycloneDX SBOM to this file")
        ap.add_argument("--registry", action="append", default=[], help="host of your own registry or mirror (repeatable)")
        ap.add_argument("--deny-licence", "--deny-license", action="append", default=[], help="licence pattern, e.g. GPL-* (repeatable)")
    return run(argv, doc="CycloneDX SBOM from lockfiles, with source, hash and licence checks.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
