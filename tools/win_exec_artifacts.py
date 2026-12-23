r"""[SAFETY: read-only] win_exec_artifacts — OFFLINE evidence of program
execution on Windows: Prefetch files and the registry hives that keep
UserAssist, the Run dialog history, ShimCache and AmCache. Own parsers, NO
network, works on any system.

Niche vs existing code: lnk_triage, usb_device_triage, mft_scan and
browser_history_triage read other artifacts. Nothing read these before.

Inputs (repeatable):
  --prefetch FILE|DIR   *.pf, versions 17 to 31, compressed or not
  --hive FILE           NTUSER.DAT, SYSTEM or Amcache.hve (.gz accepted); the
                        content decides which artifacts are read
  --timeline FILE       every record as JSON lines, for timeline_builder

What each source proves: Prefetch and UserAssist show that a program ran.
RunMRU shows what was typed into the Run dialog. ShimCache and AmCache only
show that a file was present, so they never say "ran".

Checks:
  suspicious-run-dialog-command (high)   the Run dialog started a script host
      or downloader; fake CAPTCHA pages ask people to paste exactly that
  double-extension              (high)   invoice.pdf.exe and similar
  run-from-user-folder          (medium) a program in Temp, Downloads,
      Public, the recycle bin or directly in ProgramData

Installers and updaters also run from Temp, so that is a lead. Unreadable
files are counted and named as unknown. A hive copied from a running
system may miss its newest entries; the report says so.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import codecs
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _regf import Hive, RegfError, filetime  # noqa: E402
from _triage import InputError, finding, read_bytes, run  # noqa: E402
from _xpress import huffman  # noqa: E402

SCHEMA = "secai.win-exec-artifacts/1"
EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
USER_DIR = re.compile(r"\\(appdata\\local\\temp|windows\\temp|temp|downloads|users\\public|perflogs|\$recycle\.bin)\\|"
                      r"\\programdata\\[^\\]+$", re.I)
DOUBLE = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv|html?|zip|mp[34])\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|lnk|hta)$", re.I)
RUN_HOST = re.compile(r"\b(powershell|pwsh|mshta|wscript|cscript|certutil|bitsadmin|rundll32|regsvr32|msiexec|curl|wget|bash|wsl|finger|"
                      r"nslookup|forfiles|conhost)(\.exe)?\b", re.I)
RUN_RISK = re.compile(r"https?:|\\\\[^\\]+@|\s-\w*e(nc?|ncodedcommand)?\s|\biex\b|\birm\b|\biwr\b|invoke-|downloadstring|frombase64|"
                      r"hidden|#.{0,40}(robot|captcha|verif|cloudflare)", re.I)


def parse_prefetch(data: bytes) -> dict:
    """-> {name, path, runs, times, files}; ValueError when unreadable."""
    if data[:3] == b"MAM":
        size = struct.unpack_from("<I", data, 4)[0]
        data = huffman(data[12 if data[3] & 0x80 else 8:], size)
    if len(data) < 224 or data[4:8] != b"SCCA":
        raise ValueError("not a prefetch file")
    ver = struct.unpack_from("<I", data, 0)[0]
    if ver not in (17, 23, 26, 30, 31):
        raise ValueError(f"unknown prefetch version {ver}")
    name = data[16:76].decode("utf-16-le", "replace").split("\0")[0]
    metrics, = struct.unpack_from("<I", data, 84)
    names_off, names_len = struct.unpack_from("<II", data, 100)
    if ver == 17:
        times, runs = [struct.unpack_from("<Q", data, 120)[0]], struct.unpack_from("<I", data, 144)[0]
    elif ver == 23:
        times, runs = [struct.unpack_from("<Q", data, 128)[0]], struct.unpack_from("<I", data, 152)[0]
    else:
        times = list(struct.unpack_from("<8Q", data, 128))
        runs, = struct.unpack_from("<I", data, 200 if ver >= 30 and metrics == 296 else 208)
    if names_off + names_len > len(data):
        raise ValueError("name block is cut off")
    files = [f for f in data[names_off:names_off + names_len].decode("utf-16-le", "replace").split("\0") if f]
    path = next((f for f in files if f.upper().endswith("\\" + name.upper())), name)
    return {"name": name, "path": path, "runs": runs, "times": [t for t in map(filetime, times) if t], "files": files}


def _rec(source, path, time=None, **kw) -> dict:
    return {"time": time.isoformat() if time else None, "source": source, "path": path, **kw}


def _run_mru(h: Hive) -> list[dict]:
    k = h.key(EXPLORER + r"\RunMRU")
    if not k:
        return []
    vals = {v.name: v.value for v in k.values() if isinstance(v.value, str)}
    order = [c for c in vals.get("MRUList", "") if c in vals] or sorted(n for n in vals if n != "MRUList")
    return [_rec("RunMRU", vals[c].removesuffix("\\1"), k.modified if i == 0 else None, order=i) for i, c in enumerate(order)]


def _user_assist(h: Hive) -> list[dict]:
    out, top = [], h.key(EXPLORER + r"\UserAssist")
    for guid in top.subkeys() if top else ():
        count = next((s for s in guid.subkeys() if s.name.lower() == "count"), None)
        for v in count.values() if count else ():
            name = codecs.decode(v.name, "rot13")
            if name.startswith("UEME_") or not isinstance(v.value, bytes) or len(v.raw) < 68:
                continue
            out.append(_rec("UserAssist", name, filetime(struct.unpack_from("<Q", v.raw, 60)[0]),
                            runs=struct.unpack_from("<I", v.raw, 4)[0]))
    return out


def _shim_cache(h: Hive) -> list[dict]:
    out = []
    for ctl in h.root.subkeys():
        if not ctl.name.lower().startswith("controlset"):
            continue
        k = h.key(ctl.name + r"\Control\Session Manager\AppCompatCache")
        v = k.get("AppCompatCache") if k else None
        if not v or len(v.raw) < 0x38:
            continue
        raw, p = v.raw, struct.unpack_from("<I", v.raw)[0]
        while p + 14 <= len(raw) and raw[p:p + 4] == b"10ts":
            size, n = struct.unpack_from("<IH", raw, p + 8)
            path = raw[p + 14:p + 14 + n].decode("utf-16-le", "replace")
            t = filetime(struct.unpack_from("<Q", raw, p + 14 + n)[0]) if p + 22 + n <= len(raw) else None
            out.append(_rec("ShimCache", path, t, note="file time, not a run time"))
            p += 12 + size
        break
    return out


def _amcache(h: Hive) -> list[dict]:
    out, k = [], h.key(r"Root\InventoryApplicationFile")
    for s in k.subkeys() if k else ():
        v = {x.name: x.value for x in s.values()}
        path = v.get("LowerCaseLongPath")
        if path:
            fid = str(v.get("FileId") or "")
            out.append(_rec("AmCache", path, s.modified, sha1=fid[4:] if re.fullmatch(r"0000[0-9a-f]{40}", fid) else "",
                            publisher=v.get("Publisher") or ""))
    return out


def read_hive(data: bytes) -> tuple[list[dict], bool]:
    h = Hive(data)
    rows, known = [], False
    for path, fn in ((EXPLORER, _user_assist), (EXPLORER, _run_mru), ("Select", _shim_cache), (r"Root\InventoryApplicationFile", _amcache)):
        if h.key(path):
            known = True
            rows += fn(h)
    if not known:
        raise RegfError("hive without known execution artifacts (NTUSER.DAT, SYSTEM or Amcache.hve expected)")
    return rows, h.dirty


def judge(rows: list[dict]) -> list[dict]:
    out, seen = [], set()
    for r in rows:
        p, src = r["path"], r["source"]
        if src == "RunMRU":
            if RUN_RISK.search(p) and (RUN_HOST.search(p) or p.startswith("\\\\")):
                out.append(finding("suspicious-run-dialog-command", "high", f"typed or pasted into the Run dialog: {p[:200]}", time=r["time"]))
            continue
        verb = "ran" if src in ("Prefetch", "UserAssist") else "was present"
        name = re.split(r"[\\/]", p)[-1].lower()
        if DOUBLE.search(p) and ("d", name) not in seen:
            seen.add(("d", name))
            out.append(finding("double-extension", "high", f"{p} {verb} ({src})", time=r["time"]))
        if USER_DIR.search(p) and re.search(r"\.(exe|scr|com|pif|bat|cmd|dll)$", p, re.I) and ("u", name, verb) not in seen:
            seen.add(("u", name, verb))
            out.append(finding("run-from-user-folder", "medium", f"{p} {verb} ({src})", time=r["time"]))
    return out


def collect(args):
    if not args.prefetch and not args.hive:
        raise InputError("need --prefetch or --hive")
    rows, bad, notes, read = [], [], [], 0
    for item in args.prefetch:
        p = Path(item)
        files = sorted(x for x in p.iterdir() if x.suffix.lower() == ".pf") if p.is_dir() else [p]
        if not files:
            raise InputError(f"no .pf files in {p}")
        for f in files:
            try:
                d = parse_prefetch(read_bytes(f))
            except (ValueError, struct.error, IndexError) as exc:
                bad.append(f"{f.name}: {exc}")
                continue
            read += 1
            rows += [_rec("Prefetch", d["path"], t, runs=d["runs"], name=d["name"]) for t in d["times"] or [None]]
    for item in args.hive:
        try:
            r, dirty = read_hive(read_bytes(item))
        except (RegfError, struct.error) as exc:
            bad.append(f"{Path(item).name}: {exc}")
            continue
        read += 1
        rows += r
        if dirty:
            notes.append(f"{Path(item).name}: copied while in use; the newest entries may only be in its log files")
    if not read:
        raise InputError("nothing readable: " + "; ".join(bad[:5]))
    if bad:
        notes.append(f"{len(bad)} file(s) unreadable, their content is unknown: " + "; ".join(bad[:5]))
    rows.sort(key=lambda r: (r["source"] != "Prefetch", r["source"], r.get("order", 0), r["time"] or ""))
    if args.timeline:
        Path(args.timeline).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    counts: dict = {}
    for r in rows:
        counts[r["source"]] = counts.get(r["source"], 0) + 1
    return judge(rows), {"files": read, "unreadable": len(bad), "records": counts}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--prefetch", action="append", default=[], help="prefetch file or directory (repeatable)")
        ap.add_argument("--hive", action="append", default=[], help="NTUSER.DAT, SYSTEM or Amcache.hve (repeatable)")
        ap.add_argument("--timeline", help="write every record as JSON lines")
    return run(argv, doc="Offline Windows execution artifacts: Prefetch, UserAssist, RunMRU, ShimCache, AmCache.", schema=SCHEMA,
               configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
