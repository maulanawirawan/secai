r"""[SAFETY: read-only] ios_backup_triage — triase OFFLINE backup iPhone/iPad
(folder backup Finder/iTunes/idevicebackup2 yang TIDAK terenkripsi, atau
yang sudah didekripsi analis) untuk tanda spyware tentara bayaran dan
konfigurasi berisiko. TANPA jaringan, tidak menulis ke folder backup.

Ranah: pencocokan indikator memakai mesin spyware_ioc_triage; backup
terenkripsi TIDAK didekripsi di sini (butuh kata sandi pemilik) — dicatat
UNKNOWN, bukan "bersih".

Sumber (dipetakan lewat Manifest.db, file disimpan sebagai
<fileID[:2]>/<fileID>):
  Safari History.db        HomeDomain  Library/Safari/History.db
  Pesan (iMessage/SMS)     HomeDomain  Library/SMS/sms.db
  Pemakaian data per proses WirelessDomain Library/Databases/
                           DataUsage.sqlite (ZPROCESS.ZPROCNAME)
  Profil konfigurasi       SysSharedContainerDomain-systemgroup.com.apple.
                           configurationprofiles .../ProfileTruth.plist|
                           MCProfileEvents.plist + file profil *.stub
  Info.plist / Manifest.plist (versi iOS, enkripsi)

Cek (verdict = LEAD):
  ioc-safari-history   (tier) : URL/domain indikator di riwayat Safari
  ioc-message-link     (tier) : URL/domain indikator di isi pesan
  ioc-process          (tier) : nama proses indikator di DataUsage
  config-profile       (medium): profil konfigurasi terpasang (MDM/VPN/
                                proxy/sertifikat root bisa mengalihkan &
                                membaca lalu lintas) — inventaris, cocokkan
                                dgn yang diharapkan pemilik
  ios-outdated         (medium): versi iOS di Info.plist < --min-ios
  backup-encrypted     (info) : backup terenkripsi -> semua sumber UNKNOWN

Exit: 0 tanpa temuan >= --fail-on dan sumber wajib terbaca;
      1 ada temuan >= --fail-on (default high);
      3 tanpa temuan tetapi sumber wajib UNKNOWN (mis. terenkripsi);
      2 error input.

Pemakaian:
  python tools/ios_backup_triage.py --dir ~/Backup/00008110-001A2B3C4D/
  python tools/ios_backup_triage.py --dir backup/ --min-ios 26.1 --out h.json
"""
from __future__ import annotations

import argparse
import json
import plistlib
import re
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spyware_ioc_triage as sit  # noqa: E402

SCHEMA = "secai.ios-backup-triage/1"
RANK = sit.RANK
REQUIRED = ("manifest", "safari_history", "sms", "datausage")
SOURCES = {
    "safari_history": ("HomeDomain", "Library/Safari/History.db"),
    "sms": ("HomeDomain", "Library/SMS/sms.db"),
    "datausage": ("WirelessDomain", "Library/Databases/DataUsage.sqlite"),
}
PROFILE_DOMAIN = "SysSharedContainerDomain-systemgroup.com.apple." \
                 "configurationprofiles"


def _f(check: str, severity: str, message: str, **extra) -> dict:
    return {"check": check, "severity": severity, "message": message, **extra}


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


def read_plist(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            data = plistlib.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, plistlib.InvalidFileException, ValueError):
        return {}


class Backup:
    def __init__(self, root: Path, tmp: Path):
        self.root = root
        self.tmp = tmp
        self.manifest: sqlite3.Connection | None = None

    def open_manifest(self) -> None:
        db = self.root / "Manifest.db"
        if not db.is_file():
            raise FileNotFoundError("Manifest.db tidak ada")
        copy = self.tmp / "Manifest.db"
        shutil.copy2(db, copy)
        con = sqlite3.connect(f"file:{copy}?mode=ro", uri=True)
        con.execute("SELECT fileID, domain, relativePath FROM Files LIMIT 1")
        self.manifest = con

    def locate(self, domain: str, rel: str) -> Path | None:
        assert self.manifest is not None
        row = self.manifest.execute(
            "SELECT fileID FROM Files WHERE domain=? AND relativePath=?",
            (domain, rel)).fetchone()
        if not row:
            return None
        fid = row[0]
        p = self.root / fid[:2] / fid
        if not p.is_file():
            p = self.root / fid
        return p if p.is_file() else None

    def list_domain(self, domain: str) -> list[tuple[str, str]]:
        assert self.manifest is not None
        return list(self.manifest.execute(
            "SELECT fileID, relativePath FROM Files WHERE domain=? "
            "AND flags=1", (domain,)))

    def open_db(self, path: Path) -> sqlite3.Connection:
        copy = self.tmp / (path.name + ".db")
        shutil.copy2(path, copy)
        return sqlite3.connect(f"file:{copy}?mode=ro", uri=True)


def check_urls(rows, matcher: sit.Matcher, check: str, label: str,
               findings: list[dict], seen: set) -> int:
    n = 0
    for (value,) in rows:
        if not isinstance(value, str) or not value:
            continue
        n += 1
        hits = []
        if value.startswith(("http://", "https://")):
            h = matcher.url(value)
            if h:
                hits.append(h)
        if not hits:
            hits = [ind for ind, _tok in matcher.text(value)]
        for ind in hits:
            key = (check, ind.value)
            if key in seen:
                continue
            seen.add(key)
            findings.append(_f(check, sit.severity_for(ind.tier),
                               f"{ind.type} {ind.value} (tier {ind.tier}) "
                               f"di {label}", evidence=value[:300],
                               ioc_source=ind.source))
    return n


def analyze(root: Path, matcher: sit.Matcher, min_ios: str | None
            ) -> tuple[list[dict], dict, list[str]]:
    findings: list[dict] = []
    coverage: dict[str, str] = {}
    notes: list[str] = []
    info = read_plist(root / "Info.plist")
    mani = read_plist(root / "Manifest.plist")
    ver = str(info.get("Product Version") or
              (mani.get("Lockdown", {}) or {}).get("ProductVersion") or "")
    if ver:
        coverage["info"] = f"checked (iOS {ver})"
        if min_ios and version_tuple(ver) < version_tuple(min_ios):
            findings.append(_f("ios-outdated", "medium",
                               f"iOS {ver} < {min_ios}: rantai eksploit "
                               "zero-click yang sudah ditambal masih "
                               "berlaku", ios_version=ver))
    else:
        coverage["info"] = "UNKNOWN (Info.plist/Manifest.plist absen)"
    if mani.get("IsEncrypted"):
        findings.append(_f("backup-encrypted", "info",
                           "backup terenkripsi: dekripsi dulu dengan kata "
                           "sandi pemilik; tidak ada sumber yang bisa dicek"))
        for k in REQUIRED:
            coverage[k] = "UNKNOWN (backup terenkripsi)"
        return findings, coverage, notes

    with tempfile.TemporaryDirectory(prefix="secai-ios-") as td:
        bk = Backup(root, Path(td))
        try:
            bk.open_manifest()
            coverage["manifest"] = "checked"
        except (FileNotFoundError, OSError, sqlite3.Error) as exc:
            coverage["manifest"] = f"UNKNOWN ({exc})"
            for k in SOURCES:
                coverage[k] = "UNKNOWN (Manifest.db tak terbaca)"
            return findings, coverage, notes
        seen: set = set()
        for key, (domain, rel) in SOURCES.items():
            path = bk.locate(domain, rel)
            if not path:
                coverage[key] = "UNKNOWN (tidak ada di backup)"
                continue
            try:
                con = bk.open_db(path)
                if key == "safari_history":
                    n = check_urls(con.execute(
                        "SELECT url FROM history_items"), matcher,
                        "ioc-safari-history", "riwayat Safari", findings,
                        seen)
                elif key == "sms":
                    n = check_urls(con.execute(
                        "SELECT text FROM message WHERE text IS NOT NULL"),
                        matcher, "ioc-message-link", "pesan", findings, seen)
                else:
                    n = 0
                    for (proc,) in con.execute(
                            "SELECT ZPROCNAME FROM ZPROCESS"):
                        if not proc:
                            continue
                        n += 1
                        name = str(proc).split("/")[0].strip()
                        hit = matcher.names.get(name.lower())
                        if hit and ("ioc-process", name) not in seen:
                            seen.add(("ioc-process", name))
                            findings.append(_f(
                                "ioc-process", sit.severity_for(hit.tier),
                                f"proses {name} tercatat di DataUsage "
                                f"(tier {hit.tier})", process=name,
                                ioc_source=hit.source))
                con.close()
                coverage[key] = f"checked ({n} rekaman)"
            except sqlite3.Error as exc:
                coverage[key] = f"UNKNOWN ({exc})"
        profiles = [rel for _fid, rel in bk.list_domain(PROFILE_DOMAIN)
                    if rel.endswith(".stub") or "/Profiles/" in rel]
        coverage["config_profiles"] = f"checked ({len(profiles)} file)"
        for rel in profiles:
            name = Path(rel).name
            findings.append(_f("config-profile", "medium",
                               f"profil konfigurasi terpasang: {name} — "
                               "pastikan pemilik mengenalinya (MDM/VPN/"
                               "proxy/root CA bisa membaca lalu lintas)",
                               path=rel))
        bk.manifest.close()
    return findings, coverage, notes


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="Triase OFFLINE backup iPhone untuk indikator spyware "
                    "dan konfigurasi berisiko — read-only.")
    ap.add_argument("--dir", type=Path, required=True,
                    help="folder backup (berisi Manifest.db)")
    ap.add_argument("--iocs", type=Path, action="append", default=[])
    ap.add_argument("--no-default-iocs", action="store_true")
    ap.add_argument("--min-ios", help="versi iOS minimum yang dianggap "
                                      "terkini, mis. 26.1")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not args.dir.is_dir():
        print(f"error: folder tidak ada: {args.dir}", file=sys.stderr)
        return 2
    ioc_paths = list(args.iocs)
    if (not args.no_default_iocs or not ioc_paths) and \
            sit.DEFAULT_IOCS.is_file():
        ioc_paths.insert(0, sit.DEFAULT_IOCS)
    try:
        ioc, ioc_notes = sit.load_iocs(ioc_paths)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings, coverage, notes = analyze(args.dir, sit.Matcher(ioc),
                                        args.min_ios)
    if not any(v.startswith("checked") for v in coverage.values()) and \
            not any(f["check"] == "backup-encrypted" for f in findings):
        print(f"error: {args.dir} bukan folder backup iOS yang dikenali",
              file=sys.stderr)
        return 2
    missing = [k for k in REQUIRED
               if not coverage.get(k, "").startswith("checked")]
    if missing:
        notes.append("sumber wajib tidak terbaca: " + ", ".join(missing))
    notes = ioc_notes + notes + [
        "tanpa temuan = tidak ada tanda DIKENAL di sumber yang terbaca; "
        "untuk kecurigaan konkret, minta forensik ahli"]
    verdict = "lead" if any(RANK[f["severity"]] >= RANK["medium"]
                            for f in findings) else (
        "incomplete" if missing else "no-known-indicators")
    report = {"schema": SCHEMA,
              "stats": {"findings": len(findings),
                        "indicators": ioc.count()},
              "verdict": verdict, "findings": findings,
              "coverage": coverage, "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: {f['message']}")
        print(f"-- {len(findings)} temuan; verdict={verdict}")
        for n in notes:
            print(f"note: {n}")
    if any(RANK[f["severity"]] >= RANK[args.fail_on] for f in findings):
        return 1
    return 3 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
