"""upload_validation_matrix — an in-memory upload application, weak and strict."""
from __future__ import annotations

import json
import re
import secrets

from active_helpers import proven, run_skill, serve

import upload_validation_matrix as m

PNG = "\x89PNG"


class App:
    def __init__(self, allow, rename=False, run=(), types=None, delete=True):
        self.files, self.allow, self.rename, self.run, self.delete = {}, allow, rename, run, delete
        self.types = types or {".svg": "image/svg+xml", ".html": "text/html", ".png": "image/png"}

    def __call__(self, r):
        if r.method == "POST" and r.path == "/upload":
            m_ = re.search(rb'filename="([^"]*)"\r\n(?:Content-Type: ([^\r]*)\r\n)?\r\n(.*?)\r\n--', r.body, re.S)
            name, ctype, data = m_.group(1).decode(), (m_.group(2) or b"").decode(), m_.group(3)
            if r.cookies.get("sid") != "a" or b'name="album"' not in r.body:
                return 403, [], "no"
            if not self.allow(name, ctype, data):
                return 400, [], json.dumps({"error": "file type not allowed"})
            if self.rename:
                name = secrets.token_hex(8) + ".png"
            self.files["/files/" + name if not name.startswith("../") else "/" + name[3:]] = data
            return 200, [], json.dumps({"ok": True, "url": "/files/" + name})
        r.path = r.path.replace("%20", " ")
        data = self.files.get(r.path)
        if r.method == "DELETE":
            return (204, [], "") if self.delete and self.files.pop(r.path, None) is not None else (404, [], "")
        if data is None:
            return 404, [], "missing"
        ext = "." + r.path.rsplit(".", 1)[-1].lower()
        if ext in self.run:
            a, b = re.search(rb"(\d+)\s*\*\s*(\d+)", data).groups()
            return 200, [("Content-Type", "text/html")], str(int(a) * int(b))
        return 200, [("Content-Type", self.types.get(ext, "text/plain"))], data


def _run(tmp_path, app, *extra):
    with serve(app) as (base, log):
        host = base.split("//")[1]
        f = tmp_path / "r.txt"
        f.write_text(f"POST /upload HTTP/1.1\nHost: {host}\nCookie: sid=a\nContent-Type: multipart/form-data; boundary=XX\n\n"
                     '--XX\nContent-Disposition: form-data; name="album"\n\n7\n--XX\n'
                     'Content-Disposition: form-data; name="file"; filename="me.png"\nContent-Type: image/png\n\nPNGDATA\n--XX--\n',
                     encoding="utf-8")
        res = run_skill(m, ["--request", str(f), "--scheme", "http", "--fetch", base + "/files/{name}",
                            "--delete", base + "/files/{name}", *extra], tmp_path / "o.json")
    return (*res, log)


def test_denylist_and_executable_directory(tmp_path):
    app = App(lambda n, c, d: not n.lower().endswith(".php"), run=(".phtml",))
    code, rows, meta, _, _ = _run(tmp_path, app)
    p = proven(rows)
    assert code == 0 and p and p[0]["cwe"] == "CWE-434" and p[0]["severity"] == "critical"
    assert "ext-phtml" in meta["executed"] and "svg-script" in meta["active_content"]
    assert app.files == {} and meta["left_behind"] == []


def test_strict_application_is_silent(tmp_path):
    ok = lambda n, c, d: n.lower().endswith(".png") and d.startswith(b"\x89PNG") and n.count(".") == 1 and "/" not in n  # noqa: E731
    app = App(ok, rename=True)
    _, rows, meta, _, log = _run(tmp_path, app)
    assert not proven(rows) and all(r["verdict"] == 0 for r in rows)
    assert meta["accepted"] == [] and app.files == {} and len(log) <= m.BUDGET


def test_traversal_in_the_file_name(tmp_path):
    ok = lambda n, c, d: n.endswith(".png")  # noqa: E731
    _, rows, meta, _, _ = _run(tmp_path, App(ok))
    assert meta["traversal"] and any(r["cwe"] == "CWE-22" for r in proven(rows))


def test_cleanup_failure_is_reported(tmp_path):
    _, rows, meta, err, _ = _run(tmp_path, App(lambda n, c, d: n.endswith((".png", ".svg")), delete=False))
    assert meta["left_behind"] and "left behind" in err


def test_no_cleanup_needs_an_acknowledgement(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("POST /u HTTP/1.1\nHost: 127.0.0.1:1\nContent-Type: multipart/form-data; boundary=X\n\n--X\n"
                 'Content-Disposition: form-data; name="f"; filename="a.png"\n\nx\n--X--\n', encoding="utf-8")
    code, _, _, err = run_skill(m, ["--request", str(f), "--scheme", "http"], tmp_path / "o.json")
    assert code == 2 and "--delete" in err
    code, rows, _, _ = run_skill(m, ["--request", str(f), "--scheme", "http", "--keep-files"], tmp_path / "o.json")
    assert code == 0 and "baseline" in rows[0]["description"].lower()


def test_not_a_file_upload(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("POST /u HTTP/1.1\nHost: 127.0.0.1:1\n\na=b", encoding="utf-8")
    assert run_skill(m, ["--request", str(f), "--scheme", "http", "--keep-files"], tmp_path / "o.json")[0] == 2
