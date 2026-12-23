"""[DEFEND] apk_firebase_scan — static APK triage for exposure of
Firebase/config.

What is checked (read-only, ZERO network):
  - assets/resources/google-services.json + strings.xml in the simulated dalvik
    path: embedded client.api_key, database_url, project_id
  - default Firebase RTDB URL (https://<proj>-default-rtdb.firebaseio.com)
  - sensitive files shipped in the APK: keystore/*.jks, .env, debug config
  - cleartext traffic allowed: android:usesCleartextTraffic="true" in
    AndroidManifest.xml (binary XML is not fully parsed — strings are searched in
    raw bytes; a lead, not a verdict)

All findings = L0-L1 LEAD (static, needs human verification: Firebase API keys
are in fact public by design for some uses —
the risk decision stays with the app owner).

Usage:
  python tools/apk_firebase_scan.py --source app.apk --out r.json
Exit: 0 = clean; 1 = findings; 2 = input error (not a zip / missing).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

SCHEMA = "secai.apk-firebase/1"
MAX_ENTRY_BYTES = 8 * 1024 * 1024

SENSITIVE_NAMES = re.compile(
    r"(?:\.jks|\.keystore|\.bks|\.env$|debug\.json$|settings\.json$)", re.I)
GOOGLE_JSON_RE = re.compile(r"google-services\.json$", re.I)
API_KEY_RE = re.compile(
    r"\"(?:api_key|current_key)\"\s*:\s*\"([A-Za-z0-9_-]{20,})\"")
DB_URL_RE = re.compile(
    r"\"database_url\"\s*:\s*\"(https://[^\"]+)\"", re.I)
PROJ_RE = re.compile(r"\"project_id\"\s*:\s*\"([^\"]+)\"", re.I)
CLEARTXT_RE = re.compile(rb"usesCleartextTraffic[^>]*true", re.I)
KEY_IN_XML_RE = re.compile(
    r"\"(?:api_key|AIza[0-9A-Za-z_-]{20,})\"|AIza[0-9A-Za-z_-]{20,}")


def _findings_add(findings: list, cat: str, sev: str, entry: str,
                  detail: str, masked: str | None = None) -> None:
    f = {"category": cat, "severity": sev, "entry": entry, "detail": detail}
    if masked is not None:
        f["value_masked"] = masked
    findings.append(f)


def _mask(v: str) -> str:
    return f"{v[:6]}*** (len {len(v)})" if len(v) > 6 else f"{v[:2]}***"


def scan_apk(path: str) -> dict:
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"APK not found: {path}")
    findings: list[dict] = []
    scanned = 0
    try:
        zf = zipfile.ZipFile(src)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"not a valid ZIP/APK file: {exc}")
    with zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir():
                continue
            if info.file_size > MAX_ENTRY_BYTES:
                continue
            if SENSITIVE_NAMES.search(name):
                _findings_add(findings, "sensitive-file", "high", name,
                              "keystore/credential file shipped inside the APK")
            data = zf.read(info)
            scanned += 1
            if GOOGLE_JSON_RE.search(name):
                text = data.decode("utf-8", "replace")
                for m in API_KEY_RE.finditer(text):
                    _findings_add(findings, "firebase-api-key", "medium",
                                  name, "embedded client API key "
                                  "(public by design; risk to be judged by "
                                  "the app owner)",
                                  _mask(m.group(1)))
                m = DB_URL_RE.search(text)
                if m:
                    _findings_add(findings, "rtdb-url-exposed", "medium",
                                  name, f"embedded Realtime DB URL: "
                                  f"{m.group(1)[:60]}")
                mp = PROJ_RE.search(text)
                if mp:
                    if re.search(
                            r"https://"
                            + re.escape(mp.group(1)).replace(
                                r"\-", "[-]?") + r"-default-rtdb\.",
                            text, re.I):
                        _findings_add(findings, "default-rtdb", "low", name,
                                      "embedded default-rtdb URL")
            elif name.endswith(".xml") and CLEARTXT_RE.search(data):
                _findings_add(findings, "cleartext-traffic", "medium", name,
                              "usesCleartextTraffic=true detected "
                              "(raw string; verify the manifest)")
            elif name.endswith(".xml"):
                for m in KEY_IN_XML_RE.finditer(data.decode(
                        "utf-8", "replace")):
                    _findings_add(findings, "key-in-xml", "medium", name,
                                  "API key candidate in an XML resource",
                                  _mask(m.group(0).strip('"')))
    by_cat: dict[str, int] = {}
    for f in findings:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
    return {
        "schema": SCHEMA, "source": str(src), "entries_scanned": scanned,
        "findings_total": len(findings), "by_category": by_cat,
        "findings": findings[:200],
        "rule": "static lead (L0-L1): Firebase api_keys are generally public by "
                "design — final risk is judged by the app owner; no proof no report",
        "disclaimer": "static triage; not a full app security assessment.",
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="apk_firebase_scan — static APK triage for "
                    "Firebase/config exposure (stdlib zip, zero network).")
    ap.add_argument("--source", required=True, help="file .apk")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)
    try:
        result = scan_apk(args.source)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[apk-scan] invalid input: {exc}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
    print(f"[apk-scan] {result['entries_scanned']} ZIP entries scanned "
          f"({args.source})")
    for cat, n in sorted(result["by_category"].items()):
        print(f"  - {cat}: {n}")
    print(f"[apk-scan] lead verdict: {result['findings_total']} findings")
    return 1 if result["findings_total"] else 0


if __name__ == "__main__":
    sys.exit(main())
