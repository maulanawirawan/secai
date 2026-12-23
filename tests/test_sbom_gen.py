"""sbom_gen — lockfiles to CycloneDX, with integrity and licence checks."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import sbom_gen as m  # noqa: E402

NPM = {"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/left": {"version": "1.2.3", "resolved": "https://registry.npmjs.org/left/-/left-1.2.3.tgz",
                          "integrity": "sha512-" + "A" * 86 + "==", "license": "MIT"},
    "node_modules/@s/right": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/@s/right/-/right-2.0.0.tgz",
                              "integrity": "sha512-" + "B" * 86 + "==", "license": "Apache-2.0"}}}
FILES = {
    "package-lock.json": json.dumps(NPM),
    "requirements.txt": "flask==3.0.0 \\\n    --hash=sha256:" + "a" * 64 + "\nrequests==2.32.0 --hash=sha256:" + "b" * 64 + "\n",
    "poetry.lock": '[[package]]\nname = "idna"\nversion = "3.7"\nfiles = [\n  {file = "idna.whl", hash = "sha256:' + "c" * 64 + '"},\n]\n',
    "Cargo.lock": 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "' + "d" * 64 + '"\n\n[[package]]\nname = "own"\nversion = "0.1.0"\n',
    "go.sum": "golang.org/x/net v0.25.0 h1:" + "e" * 43 + "=\ngolang.org/x/net v0.25.0/go.mod h1:" + "f" * 43 + "=\n",
    "yarn.lock": '# yarn lockfile v1\n\n"@s/a@^1.0.0", "@s/a@^1.1.0":\n  version "1.1.0"\n  resolved "https://registry.yarnpkg.com/@s/a/-/a-1.1.0.tgz#abc"\n  integrity sha512-' + "A" * 86 + "==\n",
    "composer.lock": json.dumps({"packages": [{"name": "v/p", "version": "v1.0", "license": ["BSD-3-Clause"],
                                               "dist": {"url": "https://api.github.com/x.zip", "shasum": "ab" * 20}}]}),
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  '@s/b@1.0.0':\n    resolution: {integrity: sha512-" + "A" * 86 + "==}\n",
}


def _run(tmp_path, files, *extra):
    argv = []
    for n, t in files.items():
        (tmp_path / n).write_text(t, encoding="utf-8")
        argv += ["--lock", str(tmp_path / n)]
    s, o = tmp_path / "bom.json", tmp_path / "o.json"
    code = m.main([*argv, "--sbom", str(s), "--out", str(o), *extra])
    if code == 2:
        return 2, None, None
    return code, {f["check"] for f in json.loads(o.read_text(encoding="utf-8"))["findings"]}, json.loads(s.read_text(encoding="utf-8"))


def test_every_format_yields_purls_and_no_findings(tmp_path):
    code, checks, bom = _run(tmp_path, FILES)
    purls = {c["purl"] for c in bom["components"]}
    assert (code, checks) == (0, set()) and bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert {"pkg:npm/left@1.2.3", "pkg:npm/%40s/right@2.0.0", "pkg:pypi/flask@3.0.0", "pkg:pypi/idna@3.7", "pkg:cargo/serde@1.0.200",
            "pkg:golang/golang.org/x/net@v0.25.0", "pkg:npm/%40s/a@1.1.0", "pkg:composer/v/p@v1.0", "pkg:npm/%40s/b@1.0.0"} <= purls
    assert len(purls) == len(bom["components"])
    left = next(c for c in bom["components"] if c["name"] == "left")
    assert left["licenses"][0]["license"]["id"] == "MIT" and left["hashes"][0]["alg"] == "SHA-512"


def _npm(**kw):
    d = json.loads(json.dumps(NPM))
    d["packages"]["node_modules/left"].update(kw)
    for k in [k for k, v in kw.items() if v is None]:
        del d["packages"]["node_modules/left"][k]
    return {"package-lock.json": json.dumps(d)}


def test_lockfile_tampering_shapes(tmp_path):
    cases = {"missing-hash": _npm(integrity=None), "weak-hash": _npm(integrity="sha1-abcdefghijklmnopqrstuvwxyz0="),
             "not-from-registry": _npm(resolved="git+ssh://git@github.com/x/left.git#abc"),
             "insecure-source": _npm(resolved="http://registry.npmjs.org/left/-/left-1.2.3.tgz"),
             "resolved-name-mismatch": _npm(resolved="https://registry.npmjs.org/1eft/-/1eft-1.2.3.tgz"),
             "unknown-registry": _npm(resolved="https://evil.test/left/-/left-1.2.3.tgz")}
    for want, files in cases.items():
        code, checks, _ = _run(tmp_path, files)
        assert want in checks, want
    ok = {"package-lock.json": json.dumps(NPM).replace("registry.npmjs.org", "npm.own.test")}
    assert _run(tmp_path, ok, "--registry", "npm.own.test")[1] == set()


def test_npm_alias_is_not_a_mismatch(tmp_path):
    assert _run(tmp_path, _npm(name="real", resolved="https://registry.npmjs.org/real/-/real-1.2.3.tgz"))[1] == set()


def test_yarn_alias_in_any_position(tmp_path):
    lock = ('# yarn lockfile v1\n\njsonify@^0.0.1, "jsonify@npm:@own/noop@1.0.1":\n  version "1.0.1"\n'
            '  resolved "https://registry.yarnpkg.com/@own/noop/-/noop-1.0.1.tgz#abc"\n  integrity sha512-' + "A" * 86 + "==\n")
    _, checks, bom = _run(tmp_path, {"yarn.lock": lock})
    assert checks == set() and bom["components"][0]["name"] == "@own/noop"


def test_licences(tmp_path):
    assert _run(tmp_path, _npm(license="GPL-3.0-only"), "--deny-licence", "GPL-*")[1] == {"licence-denied"}
    assert _run(tmp_path, _npm(license=None), "--deny-licence", "GPL-*")[1] == {"licence-unknown"}


def test_input_errors(tmp_path):
    assert _run(tmp_path, {})[0] == 2
    assert _run(tmp_path, {"package-lock.json": "{}"})[0] == 2
    assert _run(tmp_path, {"what.txt": "x"})[0] == 2
