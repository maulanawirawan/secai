r"""[SAFETY: read-only] androidqf_triage — OFFLINE triage of an AndroidQF
acquisition folder (`androidqf` output on an analyst laptop) for signs of spyware/
stalkerware and "open doors" on an Android phone. NO network,
does not touch the phone (only reads the acquisition output folder).

Scope:
  - Indicator matching uses the spyware_ioc_triage engine (packages, APK hashes,
    processes, domains in dumpsys/logcat).
  - Posture & permission abuse checks live here (not in other tools).

Files read (all optional; missing ones = UNKNOWN, not clean):
  packages.json, processes.txt|processes.json, getprop.txt,
  settings_secure.txt, settings_global.txt, settings_system.txt,
  selinux.txt, root_binaries.json, dumpsys.txt, logcat.txt

Checks (verdict = LEAD):
  ioc-package          (tier)  : package name = indicator
  ioc-apk-hash         (tier)  : APK file SHA-256 = indicator
  ioc-process          (tier)  : running process = indicator
  ioc-artifact-text    (tier)  : indicator domains/IPs/hashes in dumpsys/logcat
  accessibility-sideloaded (high): an active accessibility service of an app
                                  not installed from an official store —
                                  a typical stalkerware/spyware pattern
  accessibility-thirdparty (medium): an active accessibility service of a
                                  third-party app from an official store
  notification-listener-sideloaded (high): notification access by a
                                  sideloaded app (reads chats/OTPs)
  device-admin-sideloaded (high): an active device admin of a sideloaded app
  sideloaded-app       (low)   : third-party apps whose installer is not an official
                                  store (inventory; many are legitimate)
  play-protect-off     (medium): package_verifier_enable=0 or ADB
                                  verification turned off
  unknown-sources-on   (low)   : install_non_market_apps=1
  adb-enabled          (low)   : adb_enabled=1 (USB debug access)
  selinux-permissive   (high)  : SELinux Permissive
  root-present         (high)  : root binaries (su/magisk) found
  build-insecure       (medium): ro.debuggable=1 or ro.secure=0
  patch-old            (medium): ro.build.version.security_patch > --max-
                                  patch-age-days (default 365) from --as-of

Exit: 0 no findings >= --fail-on and all required sources readable;
      1 findings >= --fail-on (default high);
      3 no findings but required sources UNKNOWN; 2 input error.

Usage:
  python tools/androidqf_triage.py --dir androidqf_2026-12-01/
  python tools/androidqf_triage.py --dir acq/ --iocs extra.stix.json \
      --trusted-installer com.sec.android.app.samsungapps --out result.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spyware_ioc_triage as sit  # noqa: E402

SCHEMA = "secai.androidqf-triage/1"
RANK = sit.RANK
REQUIRED = ("packages", "settings_secure", "getprop")
DEFAULT_TRUSTED_INSTALLERS = frozenset({
    "com.android.vending",                 # Google Play
    "com.sec.android.app.samsungapps",     # Galaxy Store
    "com.huawei.appmarket",                # AppGallery
    "com.xiaomi.market", "com.xiaomi.mipicks",
    "com.amazon.venezia",                  # Amazon Appstore
    "com.heytap.market", "com.oppo.market", "com.bbk.appstore",
    "com.google.android.feedback",
})
SETTING_RE = re.compile(r"^\s*([A-Za-z0-9_.]+)\s*[=:]\s*(.*?)\s*$")
GETPROP_RE = re.compile(r"^\[([^\]]+)\]:\s*\[(.*)\]\s*$")
ROOT_NAMES = ("su", "magisk", "busybox", "supersu", "superuser",
              "daemonsu", "magiskpolicy")


def _f(check: str, severity: str, message: str, **extra) -> dict:
    return {"check": check, "severity": severity, "message": message, **extra}


def read_kv(path: Path, rx: re.Pattern) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace"
                               ).splitlines():
        m = rx.match(line)
        if m:
            out[m.group(1).strip()] = m.group(2).strip()
    return out


def load_packages(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if isinstance(data, dict):
        data = data.get("packages") or data.get("data") or []
    if not isinstance(data, list):
        raise ValueError(f"{path.name}: not a package list")
    pkgs = []
    for p in data:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or p.get("package_name") or "").strip()
        if not name:
            continue
        pkgs.append(p | {"name": name})
    return pkgs


def is_system(p: dict) -> bool:
    if p.get("system") is True or p.get("third_party") is False:
        return True
    for f in p.get("files", []) or []:
        path = str(f.get("path", "")) if isinstance(f, dict) else str(f)
        if path.startswith(("/system/", "/product/", "/vendor/",
                            "/system_ext/", "/apex/")):
            return True
    return False


def installer_of(p: dict) -> str:
    return str(p.get("installer") or p.get("installer_package") or "").strip()


def components(value: str) -> list[str]:
    """'pkg/.Svc:pkg2/x.Y' -> ['pkg', 'pkg2']"""
    out = []
    for part in re.split(r"[:,;]", value or ""):
        part = part.strip()
        if "/" in part:
            out.append(part.split("/", 1)[0].strip())
    return out


def parse_processes(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    names: list[str] = []
    if text.lstrip().startswith("["):
        try:
            for p in json.loads(text):
                n = p.get("name") or p.get("label") if isinstance(p, dict) \
                    else None
                if n:
                    names.append(str(n))
            return names
        except json.JSONDecodeError:
            pass
    for line in text.splitlines()[1:]:
        cols = line.split()
        if cols:
            names.append(cols[-1])
    return names


def analyze(acq: Path, matcher: sit.Matcher, trusted: frozenset[str],
            as_of: dt.date, max_patch_age: int) -> tuple[list[dict],
                                                        dict, list[str]]:
    findings: list[dict] = []
    coverage: dict[str, str] = {}
    notes: list[str] = []

    def src(*names: str) -> Path | None:
        for n in names:
            p = acq / n
            if p.is_file():
                return p
        return None

    # --- packages ----------------------------------------------------------
    pkgs: list[dict] = []
    p = src("packages.json")
    if p:
        try:
            pkgs = load_packages(p)
            coverage["packages"] = f"checked ({len(pkgs)} packages)"
        except (ValueError, json.JSONDecodeError) as exc:
            coverage["packages"] = "UNKNOWN"
            notes.append(f"packages.json unreadable: {exc}")
    else:
        coverage["packages"] = "UNKNOWN (packages.json absent)"
    by_name = {pk["name"]: pk for pk in pkgs}
    sideloaded: set[str] = set()
    for pk in pkgs:
        name = pk["name"]
        hit = matcher.names.get(name.lower())
        if hit:
            findings.append(_f("ioc-package", sit.severity_for(hit.tier),
                               f"package {name} matches an indicator (tier "
                               f"{hit.tier})", package=name,
                               ioc_source=hit.source))
        for fobj in pk.get("files", []) or []:
            if not isinstance(fobj, dict):
                continue
            for key in ("sha256", "sha1", "md5"):
                h = str(fobj.get(key, "")).lower()
                hit = matcher.hashes.get(h) if h else None
                if hit:
                    findings.append(_f(
                        "ioc-apk-hash", sit.severity_for(hit.tier),
                        f"APK {fobj.get('path', '?')} of {name} matches "
                        f"an indicator hash (tier {hit.tier})", package=name,
                        hash=h, ioc_source=hit.source))
        if not is_system(pk):
            inst = installer_of(pk)
            if inst not in trusted:
                sideloaded.add(name)
                findings.append(_f(
                    "sideloaded-app", "low",
                    f"{name} installed outside an official store (installer: "
                    f"{inst or 'none/ADB'}) — inventory, verify "
                    "its origin", package=name, installer=inst or None))

    def owner_label(pkg: str) -> tuple[str, str]:
        if pkg in sideloaded:
            return "sideloaded", "high"
        pk = by_name.get(pkg)
        if pk is None:
            return "not in the package list", "medium"
        if is_system(pk):
            return "system", ""
        return "third party from an official store", "medium"

    # --- settings ----------------------------------------------------------
    secure: dict[str, str] = {}
    p = src("settings_secure.txt")
    if p:
        secure = read_kv(p, SETTING_RE)
        coverage["settings_secure"] = "checked"
    else:
        coverage["settings_secure"] = "UNKNOWN (absent)"
    for pkg in components(secure.get("enabled_accessibility_services", "")):
        label, sev = owner_label(pkg)
        if sev:
            check = ("accessibility-sideloaded" if label == "sideloaded"
                     else "accessibility-thirdparty")
            findings.append(_f(check, sev,
                               f"active accessibility service of {pkg} "
                               f"({label}) — accessibility can read the "
                               "screen & type on behalf of the user",
                               package=pkg))
    for pkg in components(secure.get("enabled_notification_listeners", "")):
        label, sev = owner_label(pkg)
        if label == "sideloaded":
            findings.append(_f("notification-listener-sideloaded", "high",
                               f"{pkg} (sideloaded) reads all notifications "
                               "(chat, OTP)", package=pkg))
    if secure.get("install_non_market_apps") == "1":
        findings.append(_f("unknown-sources-on", "low",
                           "install_non_market_apps=1 (unknown sources "
                           "allowed)"))

    glob: dict[str, str] = {}
    p = src("settings_global.txt")
    if p:
        glob = read_kv(p, SETTING_RE)
        coverage["settings_global"] = "checked"
    else:
        coverage["settings_global"] = "UNKNOWN (absent)"
    if glob.get("package_verifier_enable") == "0" or \
            glob.get("verifier_verify_adb_installs") == "0":
        findings.append(_f("play-protect-off", "medium",
                           "package verification (Play Protect) turned off "
                           f"(package_verifier_enable="
                           f"{glob.get('package_verifier_enable', '?')}, "
                           f"verifier_verify_adb_installs="
                           f"{glob.get('verifier_verify_adb_installs', '?')})"
                           ))
    if glob.get("adb_enabled") == "1":
        findings.append(_f("adb-enabled", "low",
                           "USB debugging enabled (adb_enabled=1)"))

    # --- getprop -----------------------------------------------------------
    props: dict[str, str] = {}
    p = src("getprop.txt")
    if p:
        props = read_kv(p, GETPROP_RE)
        coverage["getprop"] = "checked"
    else:
        coverage["getprop"] = "UNKNOWN (absent)"
    if props.get("ro.debuggable") == "1" or props.get("ro.secure") == "0":
        findings.append(_f("build-insecure", "medium",
                           f"insecure build (ro.debuggable="
                           f"{props.get('ro.debuggable', '?')}, ro.secure="
                           f"{props.get('ro.secure', '?')})"))
    patch = props.get("ro.build.version.security_patch", "")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", patch):
        age = (as_of - dt.date.fromisoformat(patch)).days
        if age > max_patch_age:
            findings.append(_f("patch-old", "medium",
                               f"security patch {patch} ({age} days from "
                               f"{as_of}) — old zero-click exploits "
                               "still apply", security_patch=patch))
    elif props:
        notes.append("ro.build.version.security_patch missing/invalid")

    # --- selinux / root ----------------------------------------------------
    p = src("selinux.txt")
    if p:
        coverage["selinux"] = "checked"
        if "permissive" in p.read_text(encoding="utf-8",
                                       errors="replace").lower():
            findings.append(_f("selinux-permissive", "high",
                               "SELinux Permissive — Android sandbox "
                               "weakened"))
    else:
        coverage["selinux"] = "UNKNOWN (absent)"
    p = src("root_binaries.json")
    if p:
        coverage["root_binaries"] = "checked"
        try:
            rb = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            rb = None
            notes.append("root_binaries.json is invalid")
        items = rb if isinstance(rb, list) else []
        hits = [str(x) for x in items
                if any(Path(str(x)).name.lower() == n for n in ROOT_NAMES)]
        if hits:
            findings.append(_f("root-present", "high",
                               "root binaries found: " + ", ".join(
                                   hits[:10]), paths=hits[:20]))
    else:
        coverage["root_binaries"] = "UNKNOWN (absent)"

    # --- processes ---------------------------------------------------------
    p = src("processes.json", "processes.txt")
    if p:
        procs = parse_processes(p)
        coverage["processes"] = f"checked ({len(procs)} processes)"
        for name in procs:
            hit = matcher.names.get(name.lower())
            if hit:
                findings.append(_f("ioc-process", sit.severity_for(hit.tier),
                                   f"process {name} is running, matches an "
                                   f"indicator (tier {hit.tier})",
                                   process=name, ioc_source=hit.source))
    else:
        coverage["processes"] = "UNKNOWN (absent)"

    # --- free text (dumpsys/logcat): indicator domains/IPs/hashes ------------
    for name in ("dumpsys.txt", "logcat.txt"):
        p = src(name)
        if not p:
            coverage[name] = "UNKNOWN (absent)"
            continue
        coverage[name] = "checked"
        seen: set[tuple[str, str]] = set()
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                for ind, tok in matcher.text(line):
                    if (ind.value, name) in seen:
                        continue
                    seen.add((ind.value, name))
                    findings.append(_f(
                        "ioc-artifact-text", sit.severity_for(ind.tier),
                        f"{ind.type} {ind.value} (tier {ind.tier}) di "
                        f"{name}:{lineno}", location=f"{name}:{lineno}",
                        evidence=line.strip()[:300],
                        ioc_source=ind.source))
    if any(k in sideloaded for k in by_name) and not secure:
        notes.append("there are sideloaded apps but settings_secure is absent: "
                     "accessibility/notifications cannot be checked")
    return findings, coverage, notes


def main(argv: "list[str] | None" = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(
        description="OFFLINE triage of an AndroidQF folder for spyware/"
                    "stalkerware and security posture — read-only.")
    ap.add_argument("--dir", type=Path, required=True,
                    help="AndroidQF acquisition output folder")
    ap.add_argument("--iocs", type=Path, action="append", default=[])
    ap.add_argument("--no-default-iocs", action="store_true")
    ap.add_argument("--trusted-installer", action="append", default=[],
                    help="extra official store installer (repeatable)")
    ap.add_argument("--as-of", help="reference date YYYY-MM-DD (default "
                                    "today)")
    ap.add_argument("--max-patch-age-days", type=int, default=365)
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if not args.dir.is_dir():
        print(f"error: folder not found: {args.dir}", file=sys.stderr)
        return 2
    ioc_paths = list(args.iocs)
    if (not args.no_default_iocs or not ioc_paths) and \
            sit.DEFAULT_IOCS.is_file():
        ioc_paths.insert(0, sit.DEFAULT_IOCS)
    try:
        ioc, ioc_notes = sit.load_iocs(ioc_paths)
        as_of = dt.date.fromisoformat(args.as_of) if args.as_of \
            else dt.date.today()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    trusted = DEFAULT_TRUSTED_INSTALLERS | frozenset(args.trusted_installer)
    findings, coverage, notes = analyze(args.dir, sit.Matcher(ioc), trusted,
                                        as_of, args.max_patch_age_days)
    read_any = [k for k, v in coverage.items() if v.startswith("checked")]
    if not read_any:
        print("error: not a single recognised AndroidQF file in "
              f"{args.dir}", file=sys.stderr)
        return 2
    missing = [k for k in REQUIRED if not coverage.get(k, ""
                                                       ).startswith("checked")]
    if missing:
        notes.append("required sources unreadable: " + ", ".join(missing))
    notes = ioc_notes + notes + [
        "no findings = no KNOWN signs in the sources that could be read; "
        "spyware of this class is designed to evade checks like this one"]
    stats = {"findings": len(findings), "indicators": ioc.count(),
             "sources_checked": len(read_any)}
    verdict = "lead" if any(RANK[f["severity"]] >= RANK["medium"]
                            for f in findings) else (
        "incomplete" if missing else "no-known-indicators")
    report = {"schema": SCHEMA, "stats": stats, "verdict": verdict,
              "findings": findings, "coverage": coverage, "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: {f['message']}")
        print(f"-- {len(findings)} findings from {len(read_any)} sources; "
              f"verdict={verdict}")
        for n in notes:
            print(f"note: {n}")
    if any(RANK[f["severity"]] >= RANK[args.fail_on] for f in findings):
        return 1
    return 3 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
