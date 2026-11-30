r"""[SAFETY: read-only] spyware_ioc_triage — cocokkan artefak perangkat
(riwayat browser, log DNS/proxy, ekspor pesan, file) secara OFFLINE dengan
indikator spyware tentara bayaran (mercenary spyware) dan infrastruktur
pengirimnya. TANPA jaringan, tidak mengubah apa pun di sistem.

Ranah (tidak diduplikasi):
  - Defang/refang IOC tunggal          -> ioc_defang
  - Audit kualitas bundle STIX         -> stix_bundle_audit
  - Paket Android (AndroidQF)          -> androidqf_triage
  - Backup iPhone (Manifest.db)        -> ios_backup_triage
  Alat ini = mesin pencocokan lintas-sumber yang dipakai keduanya.

Input -> mekanisme -> output:
  - Indikator (--iocs, boleh berulang; default = set bawaan
    assets/intel/mercenary-iocs.tsv). Format dikenali otomatis:
      * TSV  : indikator<TAB>tier<TAB>confidence<TAB>sumber
      * STIX 2.x bundle (pattern [domain-name:value = '...'], url, ipv4,
        file:hashes.'SHA-256', process:name, email-addr)
      * MISP event JSON (Event.Attribute[] + Object[].Attribute[])
      * teks polos, satu nilai per baris, opsional "tipe:nilai"
    Nilai ter-defang (hxxp, [.], (.), [:]) di-refang otomatis.
  - Artefak (--artifact, boleh berulang; file atau direktori):
      * SQLite Chromium (History: urls, downloads) dan Firefox
        (places.sqlite: moz_places) — dibuka read-only via salinan
        sementara, jadi file yang sedang terkunci tetap terbaca.
      * file teks/JSON/CSV/log (DNS, proxy, ekspor SMS/WhatsApp, dumpsys)
        dipindai sebagai teks.
      * --hash-root DIR: SHA-256 setiap file (dibatasi --max-hash-bytes)
        dibandingkan dgn hash sampel.
  - Mekanisme: domain = pencocokan batas-label (sub.evil.tld cocok dgn
    evil.tld, tetapi notevil.tld TIDAK); URL -> host diekstrak; IPv4 /
    CIDR; hash eksak; nama proses/paket eksak (case-insensitive).
  - Output: temuan {check, severity, tier, confidence, indicator, type,
    source, location, evidence, ioc_source} + coverage per jenis artefak
    + notes. Kegelapan TIDAK pernah dilaporkan "bersih": jenis sumber yang
    tidak bisa dibaca dicatat sebagai UNKNOWN di coverage.

Severity (verdict tetap LEAD — infrastruktur iklan/validator bisa
  terlihat tanpa infeksi):
  high   : tier sample/cc/candiru (hash sampel, server C2, domain spyware)
  medium : tier delivery/validator/candiru-ip/reclaimable
  low    : tier historical/vuln-driver/unknown (butuh verifikasi kebaruan)

Fail-closed:
  - Nol indikator ter-parse -> exit 2.
  - Nol artefak terbaca -> exit 2 (tidak ada "bersih" tanpa bukti).
  - SQLite rusak/terenkripsi -> dicatat UNKNOWN di coverage + notes.

Exit: 0 tanpa temuan >= --fail-on dan coverage lengkap;
      1 ada temuan >= --fail-on (default medium);
      3 tanpa temuan tetapi ada sumber UNKNOWN (bukti tidak lengkap);
      2 error input.

Pemakaian:
  python tools/spyware_ioc_triage.py --artifact ~/browser-copy/History
  python tools/spyware_ioc_triage.py --artifact dns.log --artifact sms.json \
      --iocs extra.stix.json --hash-root ~/Downloads --out hasil.json
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA = "secai.spyware-ioc-triage/1"
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IOCS = ROOT / "assets" / "intel" / "mercenary-iocs.tsv"
MAX_TEXT_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_HASH_BYTES = 256 * 1024 * 1024
MAX_EVIDENCE = 200

HIGH_TIERS = frozenset({"sample", "cc", "candiru"})
MEDIUM_TIERS = frozenset({"delivery", "validator", "candiru-ip",
                          "reclaimable"})
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

HEX64 = re.compile(r"^[a-f0-9]{64}$")
HEX40 = re.compile(r"^[a-f0-9]{40}$")
HEX32 = re.compile(r"^[a-f0-9]{32}$")
PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){2,}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z][a-z0-9-]{0,62}$")
# token kandidat host/IP di teks bebas
HOSTISH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
    r"[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62})(?![A-Za-z0-9_-])")
IPV4_RE = re.compile(
    r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|"
    r"1?\d?\d)){3})(?![\d.])")
HASH_TOKEN_RE = re.compile(r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}"
                           r"|[A-Fa-f0-9]{64})(?![A-Fa-f0-9])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

STIX_TERM_RE = re.compile(
    r"\[?\s*(domain-name:value|url:value|ipv4-addr:value|ipv6-addr:value|"
    r"email-addr:value|process:name|file:name|"
    r"file:hashes\.(?:'SHA-256'|\"SHA-256\"|'SHA-1'|\"SHA-1\"|'MD5'|"
    r"\"MD5\"|SHA256|SHA1|MD5))\s*=\s*'((?:[^'\\]|\\.)*)'", re.I)
STIX_TYPE = {"domain-name:value": "domain", "url:value": "url",
             "ipv4-addr:value": "ip", "ipv6-addr:value": "ip",
             "email-addr:value": "email", "process:name": "process",
             "file:name": "filename"}
MISP_TYPE = {"domain": "domain", "hostname": "domain", "url": "url",
             "uri": "url", "link": "url", "ip-dst": "ip", "ip-src": "ip",
             "ip-dst|port": "ip", "ip-src|port": "ip", "sha256": "sha256",
             "sha1": "sha1", "md5": "md5", "email-src": "email",
             "email-dst": "email", "email": "email",
             "filename|sha256": "sha256", "filename|md5": "md5",
             "filename|sha1": "sha1", "domain|ip": "domain",
             "mobile-application-id": "package", "process-name": "process"}
PREFIX_TYPE = {"domain": "domain", "host": "domain", "hostname": "domain",
               "url": "url", "ip": "ip", "ipv4": "ip", "cidr": "cidr",
               "sha256": "sha256", "sha1": "sha1", "md5": "md5",
               "email": "email", "package": "package", "pkg": "package",
               "app": "package", "process": "process", "proc": "process",
               "filename": "filename"}


@dataclass
class Indicator:
    value: str
    type: str
    tier: str = "unknown"
    confidence: str = "unknown"
    source: str = ""


@dataclass
class IocSet:
    by_type: dict[str, dict[str, Indicator]] = field(default_factory=dict)
    cidrs: list[tuple[ipaddress._BaseNetwork, Indicator]] = field(
        default_factory=list)
    skipped: int = 0

    def add(self, ind: Indicator) -> None:
        if ind.type == "cidr":
            try:
                net = ipaddress.ip_network(ind.value, strict=False)
            except ValueError:
                self.skipped += 1
                return
            self.cidrs.append((net, ind))
            return
        self.by_type.setdefault(ind.type, {}).setdefault(ind.value, ind)

    def count(self) -> int:
        return sum(len(v) for v in self.by_type.values()) + len(self.cidrs)


# label pertama nama paket Android/iOS (reverse-DNS): com.x.y, org.x.y, ...
PKG_FIRST_LABELS = frozenset({
    "com", "org", "net", "io", "de", "uk", "fr", "jp", "cn", "ru", "br",
    "kr", "edu", "gov"})


def looks_like_package(value: str) -> bool:
    """com.foo.bar = paket (reverse-DNS), foo.bar.com = domain."""
    if not PKG_RE.match(value):
        return False
    return value.split(".", 1)[0] in PKG_FIRST_LABELS


def refang(value: str) -> str:
    v = value.strip().strip("\"'<>")
    v = re.sub(r"^h(?:xx|XX)p", "http", v)
    v = re.sub(r"^fxp", "ftp", v, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."),
                 ("(dot)", "."), ("[:]", ":"), ("[://]", "://"),
                 ("[@]", "@"), ("[at]", "@")):
        v = v.replace(a, b)
    return v


def infer_type(value: str) -> str | None:
    v = value.lower()
    if HEX64.match(v):
        return "sha256"
    if HEX40.match(v):
        return "sha1"
    if HEX32.match(v):
        return "md5"
    if "://" in v:
        return "url"
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "cidr"
        except ValueError:
            return None
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if EMAIL_RE.fullmatch(v):
        return "email"
    if DOMAIN_RE.match(v):
        return "domain"
    return None


def normalize(value: str, typ: str) -> str | None:
    v = refang(value)
    if typ in ("sha256", "sha1", "md5", "domain", "email", "package",
               "process", "filename"):
        v = v.lower()
    if typ == "domain":
        v = v.rstrip(".").lstrip("*.").lstrip(".")
        return v if DOMAIN_RE.match(v) else None
    if typ == "url":
        host = url_host(v)
        return v if host else None
    if typ == "ip":
        v = v.split("|")[0].split(":")[0] if v.count(":") <= 1 else v
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return None
    if typ in ("sha256", "sha1", "md5"):
        return v if re.fullmatch(r"[a-f0-9]+", v) else None
    return v or None


def url_host(url: str) -> str | None:
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    return host or None


def _add(ioc: IocSet, raw: str, typ: str | None, tier: str = "unknown",
         conf: str = "unknown", source: str = "") -> None:
    raw = refang(raw)
    t = typ or infer_type(raw.lower())
    if not t:
        ioc.skipped += 1
        return
    if t == "cidr":
        ioc.add(Indicator(raw, "cidr", tier, conf, source))
        return
    val = normalize(raw, t)
    if not val:
        ioc.skipped += 1
        return
    if t == "url":
        ioc.add(Indicator(val.lower(), "url", tier, conf, source))
        host = url_host(val)
        if host:
            ht = "ip" if infer_type(host) == "ip" else "domain"
            ioc.add(Indicator(host, ht, tier, conf, source))
        return
    ioc.add(Indicator(val, t, tier, conf, source))


def load_tsv_or_text(path: Path, ioc: IocSet) -> None:
    label = path.name
    for line in path.read_text(encoding="utf-8", errors="replace"
                               ).splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        if "\t" in s:
            cols = [c.strip() for c in s.split("\t")]
            value = cols[0]
            tier = cols[1].lower() if len(cols) > 1 and cols[1] else "unknown"
            conf = cols[2].lower() if len(cols) > 2 and cols[2] else "unknown"
            src = cols[3] if len(cols) > 3 else label
            typ = None
            pm = re.match(r"^([A-Za-z0-9_-]{2,12}):(?!//)(.+)$", value)
            if pm and pm.group(1).lower() in PREFIX_TYPE:
                typ, value = PREFIX_TYPE[pm.group(1).lower()], pm.group(2)
            elif looks_like_package(value.lower()):
                typ = "package"
            _add(ioc, value, typ, tier, conf, src or label)
            continue
        typ = None
        m = re.match(r"^([A-Za-z0-9_-]{2,12}):(?!//)(.+)$", s)
        if m and m.group(1).lower() in PREFIX_TYPE:
            typ, s = PREFIX_TYPE[m.group(1).lower()], m.group(2).strip()
        val = s.split()[0].rstrip(",;")
        if typ is None and looks_like_package(val.lower()):
            typ = "package"
        _add(ioc, val, typ, source=label)


def load_stix(data: dict, ioc: IocSet, label: str) -> None:
    for obj in data.get("objects", []):
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        if obj.get("revoked"):
            continue
        pattern = obj.get("pattern") or ""
        tier = "unknown"
        for lab in obj.get("labels", []) or []:
            if isinstance(lab, str) and lab.lower() in HIGH_TIERS | \
                    MEDIUM_TIERS | {"historical", "vuln-driver"}:
                tier = lab.lower()
        conf = str(obj.get("confidence", "unknown"))
        for kind, value in STIX_TERM_RE.findall(pattern):
            k = kind.lower()
            value = value.replace("\\'", "'")
            if k.startswith("file:hashes"):
                h = value.lower()
                typ = ("sha256" if len(h) == 64 else "sha1" if len(h) == 40
                       else "md5" if len(h) == 32 else None)
            else:
                typ = STIX_TYPE.get(k)
            if typ:
                _add(ioc, value, typ, tier, conf,
                     obj.get("name") or obj.get("id") or label)


def load_misp(data: dict, ioc: IocSet, label: str) -> None:
    events = data.get("response", [data]) if isinstance(data, dict) else []
    for item in events:
        ev = item.get("Event", item) if isinstance(item, dict) else {}
        attrs = list(ev.get("Attribute", []) or [])
        for o in ev.get("Object", []) or []:
            attrs.extend(o.get("Attribute", []) or [])
        src = ev.get("info") or label
        for a in attrs:
            if not isinstance(a, dict) or a.get("to_ids") is False:
                continue
            typ = MISP_TYPE.get(str(a.get("type", "")).lower())
            value = str(a.get("value", ""))
            if not typ or not value:
                continue
            if "|" in value:
                left, right = value.split("|", 1)
                value = right if typ in ("sha256", "sha1", "md5") else left
            _add(ioc, value, typ, source=src)


def load_iocs(paths: list[Path]) -> tuple[IocSet, list[str]]:
    ioc = IocSet()
    notes: list[str] = []
    for p in paths:
        if not p.is_file():
            raise ValueError(f"file indikator tidak ada: {p}")
        head = p.read_text(encoding="utf-8", errors="replace")[:4096
                                                                ].lstrip()
        if head.startswith("{"):
            try:
                data = json.loads(p.read_text(encoding="utf-8",
                                              errors="replace"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON indikator tidak valid: {p}: {exc}"
                                 ) from exc
            if data.get("type") == "bundle" or "objects" in data:
                load_stix(data, ioc, p.name)
            elif "Event" in data or "response" in data:
                load_misp(data, ioc, p.name)
            else:
                raise ValueError(f"format JSON tidak dikenal: {p}")
        else:
            load_tsv_or_text(p, ioc)
        m = re.search(r"^#\s*as-of:\s*(\d{4}-\d{2}-\d{2})", head, re.M)
        if m:
            notes.append(f"{p.name}: set indikator dikurasi {m.group(1)}; "
                         "indikator baru setelah tanggal ini tidak tercakup")
    if ioc.skipped:
        notes.append(f"{ioc.skipped} baris indikator dilewati (bentuk tidak "
                     "dikenali)")
    return ioc, notes


def severity_for(tier: str) -> str:
    if tier in HIGH_TIERS:
        return "high"
    if tier in MEDIUM_TIERS:
        return "medium"
    return "low"


class Matcher:
    def __init__(self, ioc: IocSet):
        self.ioc = ioc
        self.domains = ioc.by_type.get("domain", {})
        self.ips = ioc.by_type.get("ip", {})
        self.urls = ioc.by_type.get("url", {})
        self.hashes = {**ioc.by_type.get("md5", {}),
                       **ioc.by_type.get("sha1", {}),
                       **ioc.by_type.get("sha256", {})}
        self.names = {**ioc.by_type.get("process", {}),
                      **ioc.by_type.get("package", {}),
                      **ioc.by_type.get("filename", {})}
        self.emails = ioc.by_type.get("email", {})

    def domain(self, host: str) -> Indicator | None:
        host = host.lower().rstrip(".")
        labels = host.split(".")
        for i in range(len(labels) - 1):
            cand = ".".join(labels[i:])
            hit = self.domains.get(cand)
            if hit:
                return hit
        return None

    def ip(self, value: str) -> Indicator | None:
        hit = self.ips.get(value)
        if hit:
            return hit
        if self.ioc.cidrs:
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                return None
            for net, ind in self.ioc.cidrs:
                if addr.version == net.version and addr in net:
                    return ind
        return None

    def url(self, value: str) -> Indicator | None:
        v = value.lower()
        hit = self.urls.get(v) or self.urls.get(v.rstrip("/"))
        if hit:
            return hit
        host = url_host(v)
        if not host:
            return None
        return self.ip(host) if infer_type(host) == "ip" else \
            self.domain(host)

    def text(self, text: str):
        """Yield (Indicator, token) untuk setiap kecocokan di teks bebas."""
        if self.domains:
            for m in HOSTISH_RE.finditer(text):
                hit = self.domain(m.group(1))
                if hit:
                    yield hit, m.group(1)
        if self.ips or self.ioc.cidrs:
            for m in IPV4_RE.finditer(text):
                hit = self.ip(m.group(1))
                if hit:
                    yield hit, m.group(1)
        if self.hashes:
            for m in HASH_TOKEN_RE.finditer(text):
                hit = self.hashes.get(m.group(1).lower())
                if hit:
                    yield hit, m.group(1)
        if self.emails:
            for m in EMAIL_RE.finditer(text):
                hit = self.emails.get(m.group(0).lower())
                if hit:
                    yield hit, m.group(0)
        if self.names:
            low = text.lower()
            for name, ind in self.names.items():
                start = 0
                while True:
                    i = low.find(name, start)
                    if i < 0:
                        break
                    before = low[i - 1] if i else " "
                    j = i + len(name)
                    after = low[j] if j < len(low) else " "
                    if not (before.isalnum() or before in "._-") and \
                            not (after.isalnum() or after in "_-"):
                        yield ind, text[i:j]
                        break
                    start = j


class Report:
    def __init__(self) -> None:
        self.findings: list[dict] = []
        self.coverage: dict[str, str] = {}
        self.notes: list[str] = []
        self._seen: set[tuple] = set()
        self.counts = {"artifacts": 0, "records": 0, "files_hashed": 0}

    def hit(self, ind: Indicator, source: str, location: str,
            evidence: str, check: str) -> None:
        key = (ind.type, ind.value, source, location)
        if key in self._seen:
            return
        self._seen.add(key)
        if len(self.findings) >= MAX_EVIDENCE:
            if len(self.findings) == MAX_EVIDENCE:
                self.notes.append(f"temuan dibatasi {MAX_EVIDENCE}; sisanya "
                                  "tidak ditampilkan")
                self.findings.append({"check": "truncated", "severity":
                                      "info", "message": "dibatasi"})
            return
        self.findings.append({
            "check": check, "severity": severity_for(ind.tier),
            "tier": ind.tier, "confidence": ind.confidence,
            "indicator": ind.value, "type": ind.type, "source": source,
            "location": location, "evidence": evidence[:300],
            "ioc_source": ind.source,
            "message": (f"{ind.type} {ind.value} (tier {ind.tier}) "
                        f"ditemukan di {source}: {location} — LEAD, "
                        "bukan bukti infeksi; verifikasi waktu & konteks"),
        })


def _copy_sqlite(path: Path, tmpdir: Path) -> Path:
    dst = tmpdir / (path.name + ".copy")
    shutil.copy2(path, dst)
    for suffix in ("-wal", "-shm", "-journal"):
        side = path.with_name(path.name + suffix)
        if side.is_file():
            shutil.copy2(side, tmpdir / (dst.name + suffix))
    return dst


def scan_sqlite(path: Path, m: Matcher, rep: Report, tmpdir: Path) -> bool:
    try:
        copy = _copy_sqlite(path, tmpdir)
        con = sqlite3.connect(f"file:{copy}?mode=ro", uri=True)
    except (OSError, sqlite3.Error) as exc:
        rep.notes.append(f"{path}: tidak bisa dibuka ({exc}) -> UNKNOWN")
        return False
    try:
        tables = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.DatabaseError as exc:
        rep.notes.append(f"{path}: bukan SQLite/terenkripsi ({exc}) -> "
                         "UNKNOWN")
        con.close()
        return False
    queries = []
    if "urls" in tables:
        queries.append(("browser-history", "chromium urls",
                        "SELECT url, title FROM urls"))
    if "downloads_url_chains" in tables:
        queries.append(("browser-download", "chromium downloads",
                        "SELECT url, '' FROM downloads_url_chains"))
    if "moz_places" in tables:
        queries.append(("browser-history", "firefox places",
                        "SELECT url, title FROM moz_places"))
    if "history_items" in tables:
        queries.append(("browser-history", "safari history",
                        "SELECT url, '' FROM history_items"))
    if not queries:
        # SQLite lain (mis. ekspor pesan): pindai semua kolom teks
        for t in sorted(tables):
            if re.fullmatch(r"[A-Za-z0-9_]+", t):
                queries.append(("sqlite-text", f"table {t}",
                                f"SELECT * FROM \"{t}\""))
    ok = False
    for check, label, q in queries:
        try:
            for row in con.execute(q):
                ok = True
                rep.counts["records"] += 1
                for cell in row:
                    if not isinstance(cell, str) or not cell:
                        continue
                    if cell.startswith(("http://", "https://")):
                        hit = m.url(cell)
                        if hit:
                            rep.hit(hit, label, str(path), cell, check)
                            continue
                    for ind, tok in m.text(cell):
                        rep.hit(ind, label, str(path), cell, check)
        except sqlite3.Error as exc:
            rep.notes.append(f"{path}: query {label} gagal ({exc})")
    con.close()
    return ok


def scan_text(path: Path, m: Matcher, rep: Report) -> bool:
    if path.stat().st_size > MAX_TEXT_BYTES:
        rep.notes.append(f"{path}: > {MAX_TEXT_BYTES} B, dilewati -> "
                         "UNKNOWN")
        return False
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            rep.counts["records"] += 1
            for ind, tok in m.text(line):
                rep.hit(ind, "text", f"{path}:{lineno}", line.strip(),
                        "artifact-text")
    return True


def is_sqlite(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            yield Path(dirpath) / f


def scan_artifacts(paths: list[Path], m: Matcher, rep: Report) -> None:
    with tempfile.TemporaryDirectory(prefix="secai-ioc-") as td:
        tmp = Path(td)
        for root in paths:
            if not root.exists():
                rep.coverage[str(root)] = "UNKNOWN (tidak ada)"
                rep.notes.append(f"{root}: tidak ada -> UNKNOWN")
                continue
            for p in iter_files(root):
                if p.name.endswith(("-wal", "-shm", "-journal")):
                    continue
                try:
                    if is_sqlite(p):
                        ok = scan_sqlite(p, m, rep, tmp)
                        kind = "sqlite"
                    else:
                        ok = scan_text(p, m, rep)
                        kind = "text"
                except OSError as exc:
                    ok, kind = False, "file"
                    rep.notes.append(f"{p}: gagal dibaca ({exc})")
                rep.coverage[str(p)] = f"{kind}: " + ("checked" if ok
                                                      else "UNKNOWN")
                if ok:
                    rep.counts["artifacts"] += 1


def scan_hashes(root: Path, m: Matcher, rep: Report, max_bytes: int) -> None:
    if not m.hashes:
        rep.notes.append("set indikator tidak memuat hash; --hash-root "
                         "tidak menambah cakupan")
    if not root.exists():
        rep.coverage[f"hash:{root}"] = "UNKNOWN (tidak ada)"
        return
    skipped = 0
    for p in iter_files(root):
        try:
            size = p.stat().st_size
        except OSError:
            skipped += 1
            continue
        if size > max_bytes:
            skipped += 1
            continue
        try:
            h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
            with p.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h256.update(chunk)
                    h1.update(chunk)
                    h5.update(chunk)
        except OSError:
            skipped += 1
            continue
        rep.counts["files_hashed"] += 1
        for digest in (h256.hexdigest(), h1.hexdigest(), h5.hexdigest()):
            hit = m.hashes.get(digest)
            if hit:
                rep.hit(hit, "file-hash", str(p), digest, "file-hash")
    rep.coverage[f"hash:{root}"] = "checked" + (
        f" ({skipped} file dilewati: terlalu besar/tak terbaca)"
        if skipped else "")
    if skipped:
        rep.notes.append(f"{skipped} file tidak di-hash di {root} -> "
                         "cakupan hash parsial")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Cocokkan artefak perangkat dengan indikator spyware "
                    "tentara bayaran — offline, read-only, nol jaringan.")
    ap.add_argument("--artifact", type=Path, action="append", default=[],
                    help="file/direktori artefak (boleh berulang)")
    ap.add_argument("--iocs", type=Path, action="append", default=[],
                    help="file indikator (TSV/STIX/MISP/teks); default = "
                         "set bawaan")
    ap.add_argument("--no-default-iocs", action="store_true",
                    help="jangan muat set bawaan bila --iocs diberikan")
    ap.add_argument("--hash-root", type=Path, action="append", default=[],
                    help="direktori yang file-nya di-hash (boleh berulang)")
    ap.add_argument("--max-hash-bytes", type=int,
                    default=DEFAULT_MAX_HASH_BYTES)
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="medium")
    ap.add_argument("--out", type=Path, help="simpan laporan JSON")
    ap.add_argument("--json", action="store_true")
    return ap


def run(args: argparse.Namespace) -> tuple[int, dict]:
    ioc_paths = list(args.iocs)
    if not args.no_default_iocs or not ioc_paths:
        if DEFAULT_IOCS.is_file():
            ioc_paths.insert(0, DEFAULT_IOCS)
    if not ioc_paths:
        raise ValueError("tidak ada file indikator")
    ioc, notes = load_iocs(ioc_paths)
    if ioc.count() == 0:
        raise ValueError("nol indikator ter-parse")
    if not args.artifact and not args.hash_root:
        raise ValueError("butuh --artifact atau --hash-root")
    m = Matcher(ioc)
    rep = Report()
    rep.notes.extend(notes)
    scan_artifacts(args.artifact, m, rep)
    for root in args.hash_root:
        scan_hashes(root, m, rep, args.max_hash_bytes)
    unknown = [k for k, v in rep.coverage.items() if "UNKNOWN" in v]
    if rep.counts["artifacts"] == 0 and rep.counts["files_hashed"] == 0:
        raise ValueError("nol artefak terbaca — tidak ada dasar untuk "
                         "verdict")
    real = [f for f in rep.findings if f["check"] != "truncated"]
    stats = {"indicators": ioc.count(), **rep.counts,
             "findings": len(real), "unknown_sources": len(unknown)}
    rep.notes.append("hasil tanpa temuan berarti: tidak ada indikator "
                     "DIKENAL di sumber yang BISA dibaca — bukan jaminan "
                     "perangkat bersih")
    report = {"schema": SCHEMA, "stats": stats, "findings": rep.findings,
              "coverage": rep.coverage, "notes": rep.notes,
              "verdict": "lead" if real else (
                  "incomplete" if unknown else "no-known-indicators")}
    if any(RANK[f["severity"]] >= RANK[args.fail_on] for f in real):
        return 1, report
    return (3 if unknown else 0), report


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        code, report = run(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for f in report["findings"]:
            if f["check"] == "truncated":
                continue
            print(f"[{f['severity'].upper():6}] {f['check']}: {f['message']}")
        s = report["stats"]
        print(f"-- {s['findings']} temuan; {s['artifacts']} artefak, "
              f"{s['records']} rekaman, {s['files_hashed']} file di-hash, "
              f"{s['indicators']} indikator; verdict={report['verdict']}")
        for n in report["notes"]:
            print(f"note: {n}")
    return code


if __name__ == "__main__":
    sys.exit(main())
