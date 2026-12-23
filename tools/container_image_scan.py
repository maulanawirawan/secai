"""[SAFETY: read-only] container_image_scan — OFFLINE look into a saved
container image. NO network, no container engine; nothing is started or
unpacked to disk.

Niche vs existing code: docker_audit and k8s_podsec_audit read
configuration files, container_escape_check a running host. Nothing opened
the image itself.

Input: --image FILE, an archive written by `docker save` or an OCI layout as
.tar. Every layer is read, also files that a later layer deletes: they are
still in the image and anyone who pulls it can take them out.

Checks: secret-file-in-image (critical for private keys and cloud
credentials), secret-in-environment (high), secret-in-history (high; build
arguments stay in the history), runs-as-root (medium), setuid-program
(medium; the usual system ones are left out).
Output: --sbom FILE, CycloneDX list of the installed Debian and Alpine
packages. Other package formats are not read, and the report says so.

Values of secrets never appear in the output.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import io
import json
import re
import sys
import tarfile
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, run  # noqa: E402

SCHEMA = "secai.container-image-scan/1"
MAX_READ = 64 * 1024 * 1024
SECRET_NAME = re.compile(r"(PASSW(OR)?D|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)$", re.I)
HARMLESS = re.compile(r"^(|true|false|yes|no|none|null|\d{1,5}|/.*|https?://.*|\$.*|<.*>|x+|\*+|changeme|example.*)$", re.I)
HISTORY = re.compile(r"\b([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY))=([^\s'\"]+|\"[^\"]*\"|'[^']*')", re.I)
SECRET_FILE = re.compile(r"(^|/)(id_(rsa|dsa|ecdsa|ed25519)|\.aws/credentials|\.docker/config\.json|\.netrc|\.git-credentials|\.npmrc|\.pypirc|"
                         r"\.kube/config|\.env(\.\w+)?|[^/]+\.(pem|key|p12|pfx))$", re.I)
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")
SETUID_OK = {"passwd", "su", "sudo", "mount", "umount", "chsh", "chfn", "newgrp", "gpasswd", "chage", "expiry", "unix_chkpwd", "wall", "ssh-agent",
             "ssh-keysign", "dbus-daemon-launch-helper", "pkexec", "fusermount", "fusermount3", "ping", "bbsuid", "crontab", "at", "utempter",
             "write", "pam_timestamp_check", "userhelper", "write.ul", "bsd-write"}


def _json(data: bytes, what: str):
    try:
        return json.loads(data)
    except ValueError as exc:
        raise InputError(f"{what} is not valid JSON") from exc


class Image:
    def __init__(self, path: str):
        if not Path(path).is_file():
            raise InputError(f"file not found: {path}")
        try:
            self.tar = tarfile.open(path)
            self.names = {m.name.removeprefix("./"): m for m in self.tar.getmembers()}
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise InputError(f"not a readable archive: {path}: {exc}") from exc
        if "manifest.json" in self.names:
            man = _json(self.read("manifest.json"), "manifest.json")[0]
            self.config, self.layers = _json(self.read(man["Config"]), "image configuration"), man["Layers"]
        elif "index.json" in self.names:
            doc = _json(self.read("index.json"), "index.json")
            for _ in range(3):  # an index may point to another index
                first = (doc.get("manifests") or [None])[0]
                if not first:
                    break
                doc = _json(self.read(self._blob(first["digest"])), "manifest")
            if "config" not in doc:
                raise InputError("no image manifest found")
            self.config = _json(self.read(self._blob(doc["config"]["digest"])), "image configuration")
            self.layers = [self._blob(x["digest"]) for x in doc["layers"]]
        else:
            raise InputError("neither manifest.json nor index.json inside; an image archive is expected")

    @staticmethod
    def _blob(digest: str) -> str:
        return "blobs/" + digest.replace(":", "/", 1)

    def read(self, name: str) -> bytes:
        m = self.names.get(name.removeprefix("./"))
        fh = self.tar.extractfile(m) if m else None
        if fh is None:
            raise InputError(f"{name} is missing in the archive")
        return fh.read(MAX_READ)

    def layer(self, name: str):
        """Yields (path, member, function that reads the file)."""
        m = self.names.get(name)
        raw = self.tar.extractfile(m) if m else None
        if raw is None:
            raise InputError(f"layer {name} is missing in the archive")
        magic = raw.read(4)
        raw.seek(0)
        if magic == b"\x28\xb5\x2f\xfd":
            raise InputError("a layer is compressed with zstd, which this Python cannot read; save the image without it")
        with tarfile.open(fileobj=raw) as t:
            for f in t:
                yield f.name.removeprefix("./").lstrip("/"), f, lambda f=f: (t.extractfile(f) or io.BytesIO()).read(MAX_READ)


def packages(dpkg: bytes, apk: bytes) -> list[tuple[str, str, str]]:
    out = []
    for block in dpkg.decode("utf-8", "replace").split("\n\n"):
        f = dict(re.findall(r"^(Package|Version|Status): (.*)$", block, re.M))
        if f.get("Package") and f.get("Version") and f.get("Status", "installed").endswith(" installed"):
            out.append(("deb", f["Package"], f["Version"]))
    for block in apk.decode("utf-8", "replace").split("\n\n"):
        f = dict(re.findall(r"^([PV]):(.*)$", block, re.M))
        if f.get("P") and f.get("V"):
            out.append(("apk", f["P"], f["V"]))
    return sorted(set(out))


def collect(args):
    img = Image(args.image)
    cfg = img.config.get("config") or {}
    out = []
    user = str(cfg.get("User") or "").split(":")[0]
    if user in ("", "0", "root"):
        out.append(finding("runs-as-root", "medium", "no user is set, so programs run as root unless the start command changes it"))
    for e in cfg.get("Env") or []:
        k, _, v = str(e).partition("=")
        if SECRET_NAME.search(k) and not HARMLESS.match(v):
            out.append(finding("secret-in-environment", "high", f"environment variable {k} carries a value ({len(v)} characters)"))
    for h in img.config.get("history") or []:
        for k, v in HISTORY.findall(str(h.get("created_by") or "")):
            if not HARMLESS.match(v.strip("\"'")):
                out.append(finding("secret-in-history", "high", f"build history contains a value for {k}"))
    secrets, gone, setuid = {}, set(), {}
    last: dict[str, bytes] = {}
    files = 0
    wanted = {"var/lib/dpkg/status", "lib/apk/db/installed", "usr/lib/apk/db/installed", "etc/os-release", "usr/lib/os-release"}
    other_db = False
    for no, name in enumerate(img.layers, 1):
        try:
            for path, m, read in img.layer(name):
                files += 1
                base = path.rsplit("/", 1)[-1]
                if base.startswith(".wh."):
                    gone.add(path.replace(".wh.", "", 1))
                    continue
                if not m.isfile():
                    continue
                gone.discard(path)
                if path in wanted or path.startswith("var/lib/dpkg/status.d/") and not path.endswith(".md5sums"):
                    if path.startswith("var/lib/dpkg/status.d/"):
                        last["var/lib/dpkg/status"] = last.get("var/lib/dpkg/status", b"") + b"\n\n" + read()
                    else:
                        last[path] = read()
                other_db = other_db or path.startswith(("var/lib/rpm/", "usr/lib/sysimage/rpm/"))
                if m.mode & 0o6000 and base not in SETUID_OK:
                    setuid[path] = m.mode
                if SECRET_FILE.search(path) and m.size:
                    data = read()
                    key = bool(PRIVATE_KEY.search(data))
                    if key or not re.search(r"\.(pem|key|p12|pfx)$", path, re.I) or path.lower().endswith((".p12", ".pfx")):
                        secrets[path] = (no, key or path.endswith((".aws/credentials", ".kube/config", ".git-credentials")))
        except (tarfile.TarError, EOFError) as exc:
            raise InputError(f"layer {no} is damaged: {exc}") from exc
    for path, (no, strong) in sorted(secrets.items()):
        hidden = path in gone or any(path.startswith(g + "/") for g in gone)
        out.append(finding("secret-file-in-image", "critical" if strong else "high", f"/{path} in layer {no}"
                           + (", deleted by a later layer but still in the image" if hidden else ""), path="/" + path))
    for path, mode in sorted(setuid.items()):
        out.append(finding("setuid-program", "medium", f"/{path} runs with the rights of its owner (mode {mode:o})", path="/" + path))
    rel = dict(re.findall(r'^(ID|VERSION_ID)="?([^"\n]*)"?', (last.get("etc/os-release") or last.get("usr/lib/os-release") or b"").decode("utf-8", "replace"), re.M))
    pk = packages(last.get("var/lib/dpkg/status", b""), last.get("lib/apk/db/installed") or last.get("usr/lib/apk/db/installed", b""))
    if args.sbom:
        distro = rel.get("ID") or "unknown"
        comps = [{"type": "library", "name": n, "version": v, "purl": f"pkg:{k}/{distro}/{urllib.parse.quote(n)}@{urllib.parse.quote(v, safe='')}"}
                 for k, n, v in pk]
        Path(args.sbom).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                               "components": [{**c, "bom-ref": c["purl"]} for c in comps]}, indent=2) + "\n", encoding="utf-8")
    notes = []
    if other_db:
        notes.append("the image has an RPM database, which is not read; its packages are missing in the SBOM")
    elif not pk:
        notes.append("no Debian or Alpine package list found; the SBOM is empty, which does not mean there are no packages")
    return out, {"layers": len(img.layers), "files": files, "packages": len(pk), "os": f"{rel.get('ID', '?')} {rel.get('VERSION_ID', '')}".strip()}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--image", required=True, help="image archive (docker save, or an OCI layout as .tar)")
        ap.add_argument("--sbom", help="write a CycloneDX list of the installed packages")
    return run(argv, doc="Offline scan of a saved container image.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
