r"""[SAFETY: read-only] pkg_typosquat_check — OFFLINE detection of typosquat/
brandjack package names in dependency manifests (requirements.txt,
package.json, pyproject.toml, or raw name lists) using standard
mutations + edit distance against a bundled corpus of popular packages.
ZERO network.

Existing secai counterparts that are NOT duplicated:
  - dep_confusion_check  : internal names that are claimable in a registry
  - supplychain_check    : version/hash pins + the poisoned package blocklist
  - skills/typosquat_watch (domain CT drift, not package names)
This tool fills the gap: NAME similarity to popular packages before
installation (T1195.002).

Input -> mechanism -> output:
  - Input : --file manifest/lockfile (requirements.txt / package.json /
            pyproject.toml — core dependencies parsed), or --name N
            (repeatable) with --ecosystem.
  - Mechanism: name canonicalisation -> popular corpus check -> mutations:
            edit distance 1-2, delimiter swap, word-order swap,
            scope confusion (npm @scope/name), suffix/plural, and
            non-ASCII characters (homoglyphs).
  - Output: findings {check, severity, package, target, distance} +
            meta (corpus size per ecosystem, limitation).

Checks (severity):
  homoglyph-name      (high)  : the name contains non-ASCII characters
  typo-distance-1     (high)  : edit distance 1 to a popular package
  delimiter-swap      (high)  : cross_env ~ cross-env (separator dropped)
  word-order-swap     (high)  : a-b ~ b-a
  scope-confusion     (medium) : @scope/name ~ scope-name / name
  typo-distance-2     (medium) : edit distance 2 to a popular package
  suffix-variant      (medium) : package + 's' / '-js' / '-py' / '.js'
  Exact names in the corpus are NOT findings (corpus = a popular subset;
  unknown names can be legitimate OR a new squat — check the live registry).

Fail-closed:
  - missing / unparseable file / ZERO names -> exit 2.
  - unparsed lines are recorded in meta (max 20), not silently dropped.
  - corpus = a curated snapshot (not a complete list) — the limitation is
    written in meta; the block decision belongs to a human, not this tool.

Exit: 0 clean; 1 findings >= --fail-on (default medium); 2 error.

Usage:
  python tools/pkg_typosquat_check.py --file requirements.txt
  python tools/pkg_typosquat_check.py --file package.json
  python tools/pkg_typosquat_check.py --name reqeusts --ecosystem pypi
  python tools/pkg_typosquat_check.py --file lock.txt --fail-on high
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.pkg-typosquat-check/1"
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_UNPARSED_SAMPLES = 20

# Curated popular corpus — a static snapshot (Nov 2026), a subset of names
# widely known per ecosystem. NOT a complete registry list.
CORPUS_PYPI = frozenset({
    "requests", "numpy", "pandas", "boto3", "botocore", "flask",
    "django", "fastapi", "urllib3", "certifi", "setuptools", "wheel",
    "pip", "httpx", "aiohttp", "celery", "click", "cryptography",
    "pillow", "pyyaml", "sqlalchemy", "pytest", "black", "mypy",
    "pylint", "scikit-learn", "tensorflow", "torch", "keras",
    "matplotlib", "scipy", "beautifulsoup4", "lxml", "openpyxl",
    "gunicorn", "uvicorn", "pydantic", "starlette", "tqdm", "rich",
    "attrs", "python-dateutil", "python-dotenv", "pytz", "redis",
    "pymongo", "psycopg2", "paramiko", "fabric", "ansible", "docker",
    "kubernetes", "awscli", "s3transfer", "jinja2", "markupsafe",
    "werkzeug", "itsdangerous", "marshmallow", "jsonschema", "six",
    "idna", "charset-normalizer", "typing-extensions", "packaging",
    "psutil", "grpcio", "protobuf", "pika", "kafka-python",
    "elasticsearch", "prometheus-client", "sentry-sdk",
    "opencv-python", "networkx", "sympy", "numba", "h5py", "dask",
    "xgboost", "lightgbm", "spacy", "nltk", "gensim", "jupyter",
    "notebook", "ipython", "pygments", "oauthlib", "requests-oauthlib",
    "google-auth", "pyjwt", "cffi", "greenlet", "eventlet", "gevent",
    "twisted", "scrapy", "selenium", "playwright", "watchdog",
    "orjson", "ujson", "tabulate", "colorama", "shellingham",
})
CORPUS_NPM = frozenset({
    "lodash", "lodash-es", "express", "react", "react-dom", "vue",
    "angular", "next", "nuxt", "svelte", "axios", "node-fetch",
    "moment", "dayjs", "luxon", "date-fns", "underscore", "jquery",
    "bootstrap", "tailwindcss", "postcss", "sass", "webpack", "vite",
    "rollup", "esbuild", "typescript", "eslint", "prettier", "jest",
    "mocha", "chai", "sinon", "npm", "yarn", "chalk", "commander",
    "inquirer", "yargs", "minimist", "dotenv", "config",
    "express-session", "passport", "jsonwebtoken", "bcrypt",
    "bcryptjs", "mongoose", "sequelize", "knex", "prisma", "graphql",
    "socket.io", "ws", "fastify", "koa", "body-parser", "cors",
    "helmet", "morgan", "multer", "uuid", "nanoid", "crypto-js",
    "js-yaml", "mime-types", "mqtt", "amqplib", "kafkajs", "redis",
    "ioredis", "pg", "mysql2", "sqlite3", "mongodb", "aws-sdk",
    "firebase", "stripe", "twilio", "nodemailer", "puppeteer",
    "playwright", "cheerio", "jsdom", "cross-env", "npm-run-all",
    "core-js", "regenerator-runtime", "classnames", "prop-types",
    "zustand", "redux", "react-router", "vue-router", "pinia",
    "vuetify", "element-plus", "ant-design", "styled-components",
    "@types/node", "@types/react", "semver", "rimraf", "glob",
    "tar", "fs-extra", "shelljs", "execa", "listr", "ora", "debug",
})

_SUFFIXES = ("-js", "-py", "-node", ".js", "-cli", "-core", "-lib")
_NON_ASCII = re.compile(r"[^\x00-\x7f]")
_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*"
    r"(?:[=<>!~]=?.*)?$")
_PYPROJECT_DEP = re.compile(
    r"[\"']([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?[\"']\s*([=<>~].*)?$")


def canonical(name: str) -> str:
    """PEP 503-style canonicalisation for cross-ecosystem comparison."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _compact(name: str) -> str:
    return re.sub(r"[-_.]", "", name.lower())


def edit_distance(a: str, b: str, cap: int = 2) -> int:
    """Bounded Damerau-Levenshtein edit distance (substitution, insert,
    delete, AND adjacent transposition = 1 edit — consistent with the
    "swapped/transposed" typosquat primitive); returns cap+1 when it exceeds
    cap (early exit per row)."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        row_min = cap + 1
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            v = min(d[i - 1][j] + 1, d[i][j - 1] + 1,
                    d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] \
                    and a[i - 2] == b[j - 1]:
                v = min(v, d[i - 2][j - 2] + 1)
            d[i][j] = v
            row_min = min(row_min, v)
        if row_min > cap:
            return cap + 1
    return d[la][lb]


def _word_order(name: str) -> str:
    parts = re.split(r"[-_.]", name.lower())
    if len(parts) < 2:
        return ""
    return "-".join(reversed(parts))


def _match_corpus(name: str, corpus: frozenset[str],
                  ) -> tuple[str, str, int]:
    """Find the closest target in the corpus -> (target, primitive, distance).
    Primitives: exact/typo-1/typo-2; empty when not close."""
    canon = canonical(name)
    if canon in {canonical(c) for c in corpus}:
        return canon, "exact", 0
    best = ("", "", 3)
    for cand in corpus:
        cc = canonical(cand)
        d = edit_distance(canon, cc, cap=2)
        if d < best[2]:
            best = (cand, f"typo-{d}" if d else "exact", d)
        if best[2] == 1:
            break
    if best[2] in (1, 2):
        return best
    return "", "", 3


def check_name(name: str, corpus: frozenset[str]) -> list[dict]:
    """One name -> list of findings (can be more than one primitive)."""
    findings: list[dict] = []
    base = {"package": name}
    if _NON_ASCII.search(name):
        findings.append({
            "check": "homoglyph-name", "severity": "high",
            "message": "the name contains non-ASCII characters (homoglyph/"
                       "punycode-style confusion)",
            **base,
        })
        return findings

    target, primitive, dist = _match_corpus(name, corpus)
    if primitive == "exact":
        return findings
    if dist == 1:
        findings.append({
            "check": "typo-distance-1", "severity": "high",
            "message": f"edit distance 1 to the popular package '{target}' "
                       "— typosquat candidate",
            "target": target, "distance": 1, **base,
        })
    elif dist == 2:
        findings.append({
            "check": "typo-distance-2", "severity": "medium",
            "message": f"edit distance 2 to the popular package '{target}' "
                       "— a near miss worth checking",
            "target": target, "distance": 2, **base,
        })

    comp_name = _compact(name)
    for cand in corpus:
        if _compact(cand) == comp_name and canonical(cand) != canonical(name):
            findings.append({
                "check": "delimiter-swap", "severity": "high",
                "message": f"identical to the popular package '{cand}' after "
                           "removing -/_ separators (cross-env ~ crossenv)",
                "target": cand, **base,
            })
            break

    wo = _word_order(name)
    for cand in corpus:
        if wo and canonical(wo) == canonical(cand):
            findings.append({
                "check": "word-order-swap", "severity": "high",
                "message": f"word order reversed from the popular package "
                           f"'{cand}' (python-dateutil ~ "
                           "dateutil-python)",
                "target": cand, **base,
            })
            break

    m = re.match(r"@([^/]+)/(.+)", name)
    scoped_variants: set[str] = set()
    if m:
        scope, bare = m.group(1), m.group(2)
        scoped_variants = {f"{scope}-{bare}", f"{scope}_{bare}",
                           bare, f"{bare}-{scope}"}
    else:
        # the other direction: a plain name posing as a popular scoped package
        for cand in corpus:
            sm = re.match(r"@([^/]+)/(.+)", cand)
            if sm:
                s, b = sm.group(1), sm.group(2)
                scoped_variants.update({
                    f"{s}-{b}", f"{s}_{b}", b, f"{b}-{s}"})
    if scoped_variants:
        for cand in scoped_variants:
            if canonical(cand) == canonical(name) \
                    and "/" not in cand:
                findings.append({
                    "check": "scope-confusion", "severity": "medium",
                    "message": f"'{name}' acts as a de-scoped "
                               "variant of a popular scoped package "
                               "(@types/node ~ types-node) — may be legitimate "
                               "(different namespace) OR impersonation",
                    **base,
                })
                break

    if not findings:
        for cand in corpus:
            cc = canonical(cand)
            for suf in _SUFFIXES:
                if canonical(name) in {
                        cc + suf, cc + "s", cc.replace("-", "") + suf}:
                    findings.append({
                        "check": "suffix-variant", "severity": "medium",
                        "message": f"suffix variant of the popular package "
                                   f"'{cand}' ({name})",
                        "target": cand, **base,
                    })
                    break
            if findings:
                break
    return findings


def parse_manifest(path: Path) -> tuple[list[str], str, list[str]]:
    """File -> (list of names, ecosystem, unparsed lines)."""
    names: list[str] = []
    unparsed: list[str] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json" or path.name == "package.json":
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"{path}: invalid JSON ({exc})") from None
        deps: dict[str, str] = {}
        for key in ("dependencies", "devDependencies",
                    "optionalDependencies", "peerDependencies"):
            deps.update(data.get(key) or {})
        return sorted(deps), "npm", []
    if path.suffix.lower() in (".toml",) or path.name.startswith("pyproject"):
        eco = "pypi"
        in_deps = False
        for idx, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if s.startswith("["):
                in_deps = s in ("[project]", "[project.optional-dependencies]",
                                "[tool.poetry.dependencies]")
                continue
            if not in_deps or not s or s.startswith("#"):
                continue
            m = _PYPROJECT_DEP.search(s)
            if m:
                names.append(m.group(1))
            elif len(unparsed) < MAX_UNPARSED_SAMPLES:
                unparsed.append(f"L{idx}:{s[:100]}")
        return sorted(set(names)), eco, unparsed
    # default: requirements.txt style (pypi)
    for idx, line in enumerate(text.splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith(("-", ".")) or "://" in s:
            continue  # -r, --index-url, path deps: deliberately skipped
        m = _REQ_LINE.match(s)
        if m:
            names.append(m.group(1))
        elif len(unparsed) < MAX_UNPARSED_SAMPLES:
            unparsed.append(f"L{idx}:{s[:100]}")
    if not names and unparsed:
        raise ValueError(f"{path}: zero package names parsed "
                         f"({len(unparsed)} unparsed lines)")
    return sorted(set(names)), "pypi", unparsed


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="OFFLINE detection of typosquat package names vs a bundled "
                    "popular corpus — zero network (T1195.002)")
    ap.add_argument("--file", help="requirements.txt / package.json / "
                                   "pyproject.toml")
    ap.add_argument("--name", action="append", default=[],
                    help="a single package name (repeatable)")
    ap.add_argument("--ecosystem", choices=["pypi", "npm"],
                    default="pypi",
                    help="ecosystem for --name (default pypi); "
                         "--file is detected automatically")
    ap.add_argument("--fail-on", choices=["high", "medium"],
                    default="medium")
    ap.add_argument("--out", help="write the JSON result to this file")
    args = ap.parse_args(argv)

    names: list[str] = []
    eco = args.ecosystem
    unparsed: list[str] = []
    if args.file:
        path = Path(args.file)
        if not path.exists():
            print(f"ERROR: {args.file}: file not found", file=sys.stderr)
            return 2
        if path.stat().st_size > MAX_FILE_BYTES:
            print(f"ERROR: {args.file} > {MAX_FILE_BYTES} byte",
                  file=sys.stderr)
            return 2
        try:
            names, eco, unparsed = parse_manifest(path)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    names = list(names) + list(args.name)
    if not names:
        print("ERROR: no package names (use --file or --name)",
              file=sys.stderr)
        return 2

    corpus = CORPUS_NPM if eco == "npm" else CORPUS_PYPI
    findings: list[dict] = []
    for name in names:
        findings.extend(check_name(name, corpus))
    findings.sort(key=lambda f: (f["check"], f["package"]))

    order = {"high": 0, "medium": 1}
    result = {
        "schema": SCHEMA,
        "findings": findings,
        "stats": {
            "names_checked": len(names),
            "ecosystem": eco,
            "corpus_size": len(corpus),
        },
        "notes": [
            "corpus = a static snapshot of curated popular packages, not a "
            "complete registry list; a clean name here is no guarantee",
            "live registry enrichment (package age, download count, "
            "install scripts) = a live ops step — not built "
            "(zero network)",
        ],
        "meta": {"unparsed": unparsed,
                 "fail_on": args.fail_on,
                 "source": "internal design"},
    }
    out = json.dumps(result, ensure_ascii=False, sort_keys=True,
                     indent=2)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
    gate = order[args.fail_on]
    hit = any(order[f["severity"]] <= gate for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
