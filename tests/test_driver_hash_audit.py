"""driver_hash_audit — synthetic driver files, lists and block rules."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import driver_hash_audit as m  # noqa: E402


def _pe(version=(1, 0, 0, 0), original="demo.sys", checksum=0, cert=b"", salt=b"A"):
    head = bytearray(0x200)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    head[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", head, 0x84, 0x8664, 1)
    opt = 0x80 + 24
    struct.pack_into("<H", head, opt, 0x20B)
    struct.pack_into("<I", head, opt + 64, checksum)
    body = salt * 64 + "OriginalFilename\0".encode("utf-16-le") + b"\0\0" + (original + "\0").encode("utf-16-le")
    body += struct.pack("<IIII", 0xFEEF04BD, 0x10000, version[0] << 16 | version[1], version[2] << 16 | version[3])
    body += b"\0" * (-len(body) % 8)
    if cert:
        struct.pack_into("<II", head, opt + 144, len(head) + len(body), len(cert))
    return bytes(head) + body + cert


def _run(tmp_path, *argv):
    o = tmp_path / "o.json"
    o.unlink(missing_ok=True)
    code = m.main([*argv, "--out", str(o)])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": [], "notes": []}
    return code, {(f["check"], f["severity"]) for f in d["findings"]}, d


def _dir(tmp_path, **files):
    d = tmp_path / "drv"
    d.mkdir(exist_ok=True)
    for n, b in files.items():
        (d / (n + ".sys")).write_bytes(b)
    return str(d)


def test_image_hash_ignores_checksum_and_signature():
    a = m.pe_facts(_pe())
    b = m.pe_facts(_pe(checksum=77, cert=b"S" * 64))
    assert a["image_sha256"] == b["image_sha256"] and a["sha256"] != b["sha256"]
    assert m.pe_facts(_pe(salt=b"B"))["image_sha256"] != a["image_sha256"]
    assert a["version"] == "1.0.0.0" and a["original"] == "demo.sys"
    assert m.pe_facts(b"not a pe") is None


def test_ordinary_drivers_are_clean(tmp_path):
    code, checks, d = _run(tmp_path, "--dir", _dir(tmp_path, disk=_pe(original="disk.sys")))
    assert (code, checks) == (0, set()) and any("block rules" in n for n in d["notes"])


def test_known_abused_name_even_when_renamed(tmp_path):
    _, checks, d = _run(tmp_path, "--dir", _dir(tmp_path, update=_pe(original="RTCore64.sys")))
    assert checks == {("known-abused-driver", "high")} and "CVE-2019-16098" in d["findings"][0]["message"]


def test_fixed_version_is_not_reported(tmp_path):
    old = _run(tmp_path, "--dir", _dir(tmp_path, a=_pe((1, 3, 0, 9), "iqvw64.sys")))[1]
    assert old == {("known-abused-driver", "high")}
    assert _run(tmp_path, "--dir", _dir(tmp_path, a=_pe((1, 3, 1, 0), "iqvw64.sys")))[1] == set()


def test_block_rules_by_hash_and_by_name(tmp_path):
    drv = _pe(original="evil.sys")
    h = m.pe_facts(drv)["image_sha256"].upper()
    p = tmp_path / "rules.xml"
    p.write_text('<?xml version="1.0"?><SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><FileRules>'
                 f'<Deny ID="D1" FriendlyName="evil Hash Sha256" Hash="{h}"/>'
                 '<FileAttrib ID="F1" FriendlyName="old" FileName="old.sys" MinimumFileVersion="0.0.0.0" MaximumFileVersion="2.0.0.0"/>'
                 '</FileRules></SiPolicy>', encoding="utf-8")
    a = ["--rules", str(p)]
    assert _run(tmp_path, "--dir", _dir(tmp_path, x=drv), *a)[1] == {("blocked-driver-hash", "critical")}
    (tmp_path / "drv" / "x.sys").unlink()
    assert _run(tmp_path, "--dir", _dir(tmp_path, o=_pe((1, 9, 0, 0), "old.sys")), *a)[1] == {("blocked-driver-name", "high")}
    assert _run(tmp_path, "--dir", _dir(tmp_path, o=_pe((2, 1, 0, 0), "old.sys")), *a)[1] == set()


def test_exported_list(tmp_path):
    p = tmp_path / "d.csv"
    p.write_text('"Name","PathName","SHA256","Status"\n"disk","C:\\Windows\\System32\\drivers\\disk.sys","","Valid"\n'
                 '"x","C:\\Users\\a\\AppData\\Local\\Temp\\x.sys","","Valid"\n'
                 '"y","\\SystemRoot\\System32\\drivers\\y.sys","","NotSigned"\n'
                 f'"rent","C:\\Windows\\System32\\drivers\\abc.sys","{m.known()[1][0]}","Valid"\n', encoding="utf-8")
    code, checks, _ = _run(tmp_path, "--list", str(p))
    assert code == 1 and checks == {("driver-in-user-path", "high"), ("unsigned-driver", "medium"),
                                    ("known-abused-hash", "critical")}


def test_input_errors(tmp_path):
    assert _run(tmp_path)[0] == 2
    assert _run(tmp_path, "--dir", str(tmp_path / "none"))[0] == 2
    e = tmp_path / "e.csv"
    e.write_text("a,b\n1,2\n", encoding="utf-8")
    assert _run(tmp_path, "--list", str(e))[0] == 2


def test_own_list_names_a_cve_for_every_entry():
    names, hashes = m.known()
    assert len(names) >= 20 and all(len(h) == 64 for h in hashes)
    assert all(e["cve"].startswith("CVE-") for e in names.values())
    assert hashlib.sha256(b"").hexdigest() not in hashes
