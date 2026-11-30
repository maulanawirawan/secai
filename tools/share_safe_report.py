r"""[SAFETY: read-only] share_safe_report — ringkas satu atau lebih laporan
JSON secai menjadi laporan yang AMAN DIBAGIKAN (ke helpline keamanan
digital, tim IT, atau forum) tanpa membocorkan isi perangkat: hanya
hitungan per cek/severity/tier, verdict, status cakupan, dan saran baku.
TANPA jaringan.

Yang DIBUANG (allowlist, bukan blocklist — field baru otomatis dibuang):
  path/lokasi file, isi bukti, nilai indikator (domain/IP/hash), nama
  paket/proses, alamat Bluetooth, nama host/pengguna, pesan bebas, dan
  nama sumber pada coverage (diganti label generik + jenis).

Yang DIPERTAHANKAN:
  schema alat, verdict, hitungan per (check, severity, tier), status
  cakupan (checked / UNKNOWN) per jenis sumber, dan saran tetap per
  verdict.

Pemeriksaan kebocoran (fail-closed): keluaran dipindai ulang dengan pola
IP, e-mail, path Windows/Unix, alamat MAC, dan hash hex; bila ada yang
lolos, alat menolak menulis (exit 2) alih-alih membagikan data mentah.

Exit: 0 sukses; 2 error input atau kebocoran terdeteksi.

Pemakaian:
  python tools/share_safe_report.py --report spy.json --report android.json \
      --out bagikan.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

SCHEMA = "secai.share-safe-report/1"
SAFE_FINDING_KEYS = ("check", "severity", "tier", "type", "tracker")
SAFE_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
ADVICE = {
    "lead": "Ada indikator yang perlu ditindaklanjuti. Jangan hapus atau "
            "reset perangkat sebelum berkonsultasi; simpan laporan asli "
            "secara privat dan hubungi helpline keamanan digital.",
    "incomplete": "Tidak ada indikator di sumber yang terbaca, tetapi ada "
                  "sumber yang tidak bisa dicek. Hasil ini BUKAN bukti "
                  "perangkat bersih.",
    "clean": "Tidak ada indikator yang DIKENAL di sumber yang terbaca. Ini "
             "bukan jaminan perangkat bersih; spyware kelas ini dirancang "
             "lolos dari pemeriksaan seperti ini.",
}
LEAK_PATTERNS = {
    "ipv4": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "win-path": re.compile(r"[A-Za-z]:\\\\|\\\\\\\\"),
    "unix-path": re.compile(r"(?<![a-z0-9])/(?:home|Users|var|etc|data|"
                            r"private|tmp|sdcard|storage)/", re.I),
    "mac": re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", re.I),
    "hex-hash": re.compile(r"\b[0-9a-f]{32,64}\b", re.I),
    "domain": re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|info|"
                         r"biz|xyz|top|app|dev|me|id|ru|cn|tk)\b", re.I),
}


def safe_token(value) -> str | None:
    if value is None:
        return None
    s = str(value).strip().lower()
    return s if SAFE_TOKEN_RE.match(s) else "other"


def coverage_status(value) -> str:
    s = str(value)
    if "UNKNOWN" in s:
        return "unknown"
    if "checked" in s:
        return "checked"
    return "other"


def coverage_kind(key: str, value) -> str:
    v = str(value).lower()
    for kind in ("sqlite", "text", "hash"):
        if v.startswith(kind) or key.lower().startswith(kind + ":"):
            return kind
    k = key.lower()
    if re.fullmatch(r"[a-z0-9_.]{1,40}", k) and "/" not in k and \
            "\\" not in k:
        return k.replace(".txt", "")
    return "source"


def summarize(report: dict, idx: int) -> dict:
    schema = safe_token(report.get("schema")) or "unknown"
    counts: Counter = Counter()
    for f in report.get("findings", []) or []:
        if not isinstance(f, dict) or f.get("check") == "truncated":
            continue
        key = tuple((k, safe_token(f.get(k))) for k in SAFE_FINDING_KEYS
                    if f.get(k) is not None)
        counts[key] += 1
    findings = [dict(k) | {"count": n} for k, n in sorted(counts.items())]
    cov_raw = report.get("coverage") or {}
    coverage: Counter = Counter()
    if isinstance(cov_raw, dict):
        for k, v in cov_raw.items():
            coverage[(coverage_kind(str(k), v), coverage_status(v))] += 1
    cov = [{"kind": k, "status": s, "count": n}
           for (k, s), n in sorted(coverage.items())]
    verdict = str(report.get("verdict") or "")
    if verdict == "lead" or any(f.get("severity") in ("medium", "high")
                                for f in findings):
        v = "lead"
    elif verdict == "incomplete" or any(c["status"] == "unknown"
                                        for c in cov):
        v = "incomplete"
    else:
        v = "clean"
    return {"report": f"report-{idx}", "tool_schema": schema,
            "verdict": v, "findings": findings, "coverage": cov}


def leak_scan(text: str) -> list[str]:
    hits = []
    for name, rx in LEAK_PATTERNS.items():
        for m in rx.finditer(text):
            tok = m.group(0)
            if name == "domain" and tok.startswith("secai."):
                continue
            hits.append(f"{name}:{tok[:12]}…")
    return hits


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="Buat ringkasan laporan secai yang aman dibagikan — "
                    "tanpa path, bukti, atau nilai indikator.")
    ap.add_argument("--report", type=Path, action="append", required=True)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    parts = []
    for i, p in enumerate(args.report, 1):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {p}: {exc}", file=sys.stderr)
            return 2
        if not isinstance(data, dict) or "findings" not in data:
            print(f"error: {p}: bukan laporan secai (tidak ada 'findings')",
                  file=sys.stderr)
            return 2
        parts.append(summarize(data, i))
    verdicts = {p["verdict"] for p in parts}
    overall = ("lead" if "lead" in verdicts else
               "incomplete" if "incomplete" in verdicts else "clean")
    out = {"schema": SCHEMA, "verdict": overall, "advice": ADVICE[overall],
           "reports": parts,
           "notes": ["ringkasan ini sengaja tidak memuat lokasi, bukti, "
                     "atau nilai indikator; laporan asli tetap disimpan "
                     "privat oleh pemilik perangkat"]}
    text = json.dumps(out, ensure_ascii=False, indent=2)
    leaks = leak_scan(text)
    if leaks:
        print("error: ringkasan masih memuat data yang tampak sensitif ("
              + ", ".join(leaks[:5]) + ") — tidak ditulis", file=sys.stderr)
        return 2
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
