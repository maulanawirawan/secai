"""container_image_scan — synthetic image archives."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import container_image_scan as m  # noqa: E402

KEY = b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"
DPKG = b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.15-1\nArchitecture: amd64\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n"


def _tar(files, gz=False):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz" if gz else "w") as t:
        for name, data in files.items():
            data, mode = data if isinstance(data, tuple) else (data, 0o644)
            i = tarfile.TarInfo(name)
            i.size, i.mode = len(data), mode
            t.addfile(i, io.BytesIO(data))
    return b.getvalue()


def _image(path, layers, config=None, history=(), oci=False):
    cfg = json.dumps({"config": {"User": "app", **(config or {})}, "history": [{"created_by": h} for h in history]}).encode()
    if not oci:
        files = {"cfg.json": cfg, **{f"l{i}/layer.tar": _tar(x) for i, x in enumerate(layers)}}
        files["manifest.json"] = json.dumps([{"Config": "cfg.json", "RepoTags": ["own:1"], "Layers": [f"l{i}/layer.tar" for i in range(len(layers))]}]).encode()
    else:
        files, ds = {}, []

        def blob(data):
            h = hashlib.sha256(data).hexdigest()
            files[f"blobs/sha256/{h}"] = data
            return f"sha256:{h}"
        ds = [{"digest": blob(_tar(x, gz=True)), "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"} for x in layers]
        man = json.dumps({"config": {"digest": blob(cfg)}, "layers": ds}).encode()
        files["index.json"] = json.dumps({"manifests": [{"digest": blob(man)}]}).encode()
    path.write_bytes(_tar(files))


def _run(tmp_path, *extra, **kw):
    p, o = tmp_path / "i.tar", tmp_path / "o.json"
    _image(p, **kw)
    o.unlink(missing_ok=True)
    code = m.main(["--image", str(p), "--out", str(o), *extra])
    d = json.loads(o.read_text(encoding="utf-8"))
    return code, {f["check"] for f in d["findings"]}, d


def test_minimal_image_is_clean_in_both_formats(tmp_path):
    layers = [{"app/run.py": b"print(1)\n", "etc/ssl/certs/ca.pem": b"-----BEGIN CERTIFICATE-----\n"}]
    for oci in (False, True):
        assert _run(tmp_path, layers=layers, oci=oci)[:2] == (0, set())


def test_root_user_env_and_history(tmp_path):
    _, checks, d = _run(tmp_path, layers=[{"a": b""}], config={"User": "", "Env": ["PATH=/bin", "DB_PASSWORD=hunter2", "TOKEN_URL=https://x"]},
                        history=["RUN |1 API_TOKEN=abcdef123456 /bin/sh -c make", "RUN useradd app"])
    assert checks == {"runs-as-root", "secret-in-environment", "secret-in-history"}
    assert "hunter2" not in json.dumps(d) and "abcdef123456" not in json.dumps(d)


def test_secret_deleted_in_a_later_layer_is_still_there(tmp_path):
    _, checks, d = _run(tmp_path, layers=[{"root/.ssh/id_rsa": KEY}, {"root/.ssh/.wh.id_rsa": b""}])
    assert checks == {"secret-file-in-image"} and "deleted" in d["findings"][0]["message"]


def test_setuid_and_sbom(tmp_path):
    s = tmp_path / "bom.json"
    layers = [{"opt/tool": (b"x", 0o4755), "usr/bin/passwd": (b"x", 0o4755), "var/lib/dpkg/status": DPKG,
               "etc/os-release": b'ID=debian\nVERSION_ID="12"\n', "lib/apk/db/installed": b"P:musl\nV:1.2.5-r0\n\n"}]
    _, checks, d = _run(tmp_path, "--sbom", str(s), layers=layers)
    assert checks == {"setuid-program"} and len(d["findings"]) == 1
    purls = {c["purl"] for c in json.loads(s.read_text(encoding="utf-8"))["components"]}
    assert purls == {"pkg:deb/debian/openssl@3.0.15-1", "pkg:apk/debian/musl@1.2.5-r0"} and d["stats"]["os"] == "debian 12"


def test_not_an_image(tmp_path):
    p = tmp_path / "x.tar"
    p.write_bytes(_tar({"a": b"b"}))
    assert m.main(["--image", str(p)]) == 2
    p.write_bytes(b"no")
    assert m.main(["--image", str(p)]) == 2
