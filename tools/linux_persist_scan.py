r"""[SAFETY: read-only] linux_persist_scan — OFFLINE audit of Linux
persistence locations from a rootfs collection (forensic copy/tar archive):
cron, unit systemd, rc.local, authorized_keys, ld.so.preload,
modules-load, PAM hooks, shell profile scripts. NO network.

Scope split (NOT duplicated):
  - WINDOWS persistence (Run keys, services, tasks, WMI, startup, COM)
    -> win_persist_triage
  - logs of CRON/sudo executions that ALREADY ran -> linux_auth_triage
  - lolbin Windows -> lolbin_scan
  - here: collected Linux persistence configuration files.

Input -> mechanism -> output:
  - Input : --root DIR = the collected rootfs directory (/etc,
            /var/spool, /home, /root, /usr structure like the origin host; may be a
            subset). Read-only, ZERO network.
  - Mechanism: parse each persistence location with minimal parsers
            (6/7-column crontab + @reboot, systemd unit INI, the
            authorized_keys option-keytype-base64-comment format) and flag
            patterns: curl/wget to URLs, base64/openssl-enc/-c python,
            path /tmp //var/tmp //dev/shm, pam_exec/pam_script,
            ld.so.preload entries, the command= option in authorized_keys,
            the ssh-dss key type.
  - Output: JSON {schema, stats, findings, notes}; finding =
            {check, severity, path, line, message}.

Checks:
  cron-downloader        (high): cron entries calling curl/wget on a URL.
  unit-downloader        (high): systemd unit ExecStart* calling
                         curl/wget on a URL.
  cron-encoded-cmd       (medium): base64 -d / openssl enc / python -c.
  unit-encoded-cmd       (medium): idem di unit systemd.
  cron-tmp-path          (medium): commands referencing /tmp//var/tmp/
                         /dev/shm.
  unit-tmp-path          (medium): idem di unit systemd.
  rc-local-downloader/-encoded-cmd/-tmp-path : the same patterns in
                         /etc/rc.local (high/medium/medium).
  profile-downloader/-encoded-cmd/-tmp-path  : the same patterns in shell
                         shell (profile.d, /root/.bashrc, /root/.profile,
                         /etc/bash.bashrc, /etc/profile).
  authkey-forced-command (medium): authorized_keys with the
                         command="..." option (a forced shell when the key is used).
  authkey-weak-type      (medium): ssh-dss keys (obsolete DSA).
  authkey-unparsed       (high): authorized_keys lines that cannot be
                         extracted (fail-closed).
  ld-preload-entry       (high): /etc/ld.so.preload has entries —
                         a classic rootkit vector, rarely legitimate.
  pam-exec-hook          (medium): pam_exec.so / pam_script.so di
                         /etc/pam.d/*.
  module-load-entry      (info): custom modules via modules-load.d/*.conf
                         or /etc/modules.
  cron-reboot-entry      (info): @reboot entries — legitimate but worth a baseline.
  file-unreadable        (medium): a location file cannot be read —
                         never treated as clean.
  collection-incomplete  (medium): NO persistence locations were
                         found in the root — an incomplete collection (fail-closed,
                         not clean).

Fail-closed:
  - --root missing / not a directory -> exit 2.
  - not a single location found -> collection-incomplete.
  - unparseable authorized_keys lines -> authkey-unparsed.
  - unreadable files -> file-unreadable.

Anti-FP: only non-comment lines are evaluated; downloaders MUST
pair a curl/wget token + a URL scheme; --allow-path PREFIX (repeatable)
filters legitimate paths (vendor units) — the filtered count is recorded.

Exit: 0 clean; 1 findings >= --fail-on (default medium); 2 input error.

Usage:
  python tools/linux_persist_scan.py --root /cases/host-rootfs \
      --out persist.json
  python tools/linux_persist_scan.py --root rootfs \
      --allow-path /etc/systemd/system/multi-user.target.wants
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.linux-persist-scan/1"
MAX_FILE_BYTES = 8 * 1024 * 1024

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

RE_URL = re.compile(r"(?:https?|ftp)://", re.IGNORECASE)
RE_DOWNLOADER = re.compile(r"\b(?:curl|wget|fetch|lwp-download)\b",
                           re.IGNORECASE)
RE_ENCODED = re.compile(
    r"(?:base64\s+(?:-d|--decode|-D)|openssl\s+enc\b|"
    r"(?:python3?|perl|php)\s+(?:-(?:c|e)\b|--eval\b))", re.IGNORECASE)
RE_TMP_PATH = re.compile(r"(?:^|[\s'\"=])/(?:tmp|var/tmp|dev/shm)/",
                         re.IGNORECASE)

# (/etc crontab & cron.d = 6 columns + user; user spool = 5 columns)
RE_TIME_FIELD = re.compile(r"^(?:[@\w,*\-/]+)(?:\s+[\w,*\-/]+){0,5}$")
KEY_TYPES = {"ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256",
             "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-dss"}

CRON_DIRS = ("etc/cron.d", "var/spool/cron/crontabs", "var/spool/cron")
CRON_FILES = ("etc/crontab",)
UNIT_DIRS = ("etc/systemd/system", "usr/lib/systemd/system")
RC_LOCAL = "etc/rc.local"
PROFILE_FILES = ("root/.bashrc", "root/.profile", "etc/bash.bashrc",
                 "etc/profile")
MODULE_FILES = ("etc/modules",)


def _read(root: Path, rel: str) -> "tuple[str, str] | None":
    """Read a collection file; returns (text, err) or None when absent."""
    p = root / rel
    if not p.exists():
        return None
    try:
        if p.is_dir():
            return None
        if p.stat().st_size > MAX_FILE_BYTES:
            return "", f"file too large: {rel}"
        return p.read_text(encoding="utf-8", errors="replace"), ""
    except OSError as exc:
        return "", str(exc)


def _is_comment(line: str) -> bool:
    return (not line.strip()) or line.strip().startswith("#")


def _cmd_flags(cmd: str) -> "list[str]":
    """Classify a shell command -> list of pattern flags."""
    flags = []
    if RE_DOWNLOADER.search(cmd) and RE_URL.search(cmd):
        flags.append("downloader")
    if RE_ENCODED.search(cmd):
        flags.append("encoded")
    if RE_TMP_PATH.search(cmd):
        flags.append("tmp-path")
    return flags


FLAG_CHECKS = {
    "downloader": ("downloader", "high"),
    "encoded": ("encoded-cmd", "medium"),
    "tmp-path": ("tmp-path", "medium"),
}


def _flag_findings(check_prefix: str, flags: "list[str]", path: str,
                   line_no: int, cmd: str, out: "list[dict]") -> None:
    for fl in flags:
        kind, sev = FLAG_CHECKS[fl]
        msg = {
            "downloader": f"{check_prefix} calls a downloader on a URL — "
                          "a payload drop/pull pattern; verify the destination.",
            "encoded": f"{check_prefix} executes an encoded "
                       "payload (base64/openssl/-c) — "
                       "hiding commands is a persistence "
                       "pattern.",
            "tmp-path": f"{check_prefix} references a tmp/dev-shm path — "
                        "common payload staging.",
        }[fl]
        out.append({
            "check": f"{check_prefix}-{kind}",
            "severity": sev, "path": path, "line": line_no,
            "message": f"{msg} [command: {cmd[:120]}]",
        })


class _PersistScan:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.findings: "list[dict]" = []
        self.stats: "dict" = {"files_scanned": 0, "files_unreadable": 0,
                              "cron_entries": 0, "unit_files": 0,
                              "authkey_lines": 0, "locations_found": 0,
                              "allowed_filtered": 0}

    def unreadable(self, path: str, err: str) -> None:
        self.stats["files_unreadable"] += 1
        self.findings.append({
            "check": "file-unreadable", "severity": "medium",
            "path": path, "line": 0,
            "message": f"file cannot be read ({err}) — never "
                       "treated as clean.",
        })

    # ---- cron -------------------------------------------------------
    def scan_cron(self) -> None:
        found_any = False
        targets: "list[tuple[str, str]]" = []
        for rel in CRON_FILES:
            targets.append((rel, "system"))
        for d in CRON_DIRS:
            p = self.root / d
            if p.is_dir():
                for f in sorted(p.iterdir()):
                    if f.is_file():
                        rel = f.relative_to(self.root).as_posix()
                        targets.append((rel, "spool"
                                        if "spool" in d else "system"))
        for rel, style in targets:
            got = _read(self.root, rel)
            if got is None:
                continue
            found_any = True
            text, err = got
            if err:
                self.unreadable(rel, err)
                continue
            self.stats["files_scanned"] += 1
            for i, raw in enumerate(text.splitlines(), 1):
                if _is_comment(raw):
                    continue
                s = raw.strip()
                if re.match(r"^[A-Z_]+=", s):  # SHELL=/PATH env
                    continue
                toks = s.split(None, 6)
                if s.startswith("@"):
                    if s.lower().startswith("@reboot"):
                        self.stats["cron_entries"] += 1
                        self.findings.append({
                            "check": "cron-reboot-entry", "severity": "info",
                            "path": rel, "line": i,
                            "message": f"@reboot entry: {s[:120]} — legitimate "
                                       "but worth having in the baseline.",
                        })
                    continue
                if len(toks) < 6:
                    continue  # continuation/corrupt line — not a cron entry
                self.stats["cron_entries"] += 1
                # system (/etc/crontab, cron.d): 5 time columns + user + cmd
                # spool (user crontab): 5 time columns + cmd
                if style == "system" and len(toks) >= 7:
                    cmd = toks[6]
                else:
                    cmd = toks[5]
                flags = _cmd_flags(s)
                if flags:
                    _flag_findings("cron", flags, rel, i, cmd,
                                   self.findings)
        if found_any:
            self.stats["locations_found"] += 1

    # ---- systemd ----------------------------------------------------
    def scan_units(self) -> None:
        found_any = False
        for d in UNIT_DIRS:
            p = self.root / d
            if not p.is_dir():
                continue
            for f in sorted(p.rglob("*.service")):
                if not f.is_file():
                    continue
                rel = f.relative_to(self.root).as_posix()
                got = _read(self.root, rel)
                if got is None:
                    continue
                found_any = True
                text, err = got
                if err:
                    self.unreadable(rel, err)
                    continue
                self.stats["files_scanned"] += 1
                self.stats["unit_files"] += 1
                section = ""
                for i, raw in enumerate(text.splitlines(), 1):
                    line = raw.strip()
                    if _is_comment(line):
                        continue
                    if line.startswith("[") and line.endswith("]"):
                        section = line[1:-1].lower()
                        continue
                    if section != "service" or "=" not in line:
                        continue
                    key, val = line.split("=", 1)
                    if key.strip().lower() not in (
                            "execstart", "execstartpre", "execstartpost",
                            "execreload"):
                        continue
                    cmd = val.strip()
                    flags = _cmd_flags(cmd)
                    if flags:
                        _flag_findings("unit", flags, rel, i, cmd,
                                       self.findings)
        if found_any:
            self.stats["locations_found"] += 1

    # ---- rc.local ----------------------------------------------------
    def scan_rc_local(self) -> None:
        got = _read(self.root, RC_LOCAL)
        if got is None:
            return
        self.stats["locations_found"] += 1
        text, err = got
        if err:
            self.unreadable(RC_LOCAL, err)
            return
        self.stats["files_scanned"] += 1
        for i, raw in enumerate(text.splitlines(), 1):
            if _is_comment(raw):
                continue
            flags = _cmd_flags(raw.strip())
            if flags:
                _flag_findings("rc-local", flags, RC_LOCAL, i,
                               raw.strip(), self.findings)

    # ---- authorized_keys ---------------------------------------------
    def scan_authkeys(self) -> None:
        found_any = False
        cands: "list[str]" = []
        for d in ("root/.ssh", "home"):
            p = self.root / d
            if not p.is_dir():
                continue
            if d == "root/.ssh":
                cands.append("root/.ssh/authorized_keys")
                continue
            for f in sorted(p.rglob("authorized_keys")):
                if f.is_file():
                    cands.append(f.relative_to(self.root).as_posix())
        for rel in cands:
            got = _read(self.root, rel)
            if got is None:
                continue
            found_any = True
            text, err = got
            if err:
                self.unreadable(rel, err)
                continue
            self.stats["files_scanned"] += 1
            for i, raw in enumerate(text.splitlines(), 1):
                line = raw.strip()
                if _is_comment(line):
                    continue
                toks = line.split()
                # the KEY TYPE token marks the boundary: before = options
                # (may be multi-token because of spaces in quotes), after
                # = blob + comment
                ki = next((j for j, t in enumerate(toks)
                           if t in KEY_TYPES), None)
                if ki is None:
                    self.findings.append({
                        "check": "authkey-unparsed", "severity": "high",
                        "path": rel, "line": i,
                        "message": "the authorized_keys line's key type "
                                   "cannot be extracted (fail-closed) "
                                   "— check the format/corruption.",
                    })
                    continue
                self.stats["authkey_lines"] += 1
                opts = toks[:ki]
                if any(o.lower().startswith("command=")
                       for o in opts):
                    self.findings.append({
                        "check": "authkey-forced-command",
                        "severity": "medium", "path": rel, "line": i,
                        "message": "a key with the command= option — "
                                   "a FORCED shell when the key is used; "
                                   "verify its command.",
                    })
                if toks[ki] == "ssh-dss":
                    self.findings.append({
                        "check": "authkey-weak-type", "severity":
                            "medium", "path": rel, "line": i,
                        "message": "obsolete ssh-dss (DSA) key — "
                                   "migrate to ed25519/rsa>=3072.",
                    })
        if found_any:
            self.stats["locations_found"] += 1

    # ---- ld.so.preload ------------------------------------------------
    def scan_ld_preload(self) -> None:
        got = _read(self.root, "etc/ld.so.preload")
        if got is None:
            return
        self.stats["locations_found"] += 1
        text, err = got
        if err:
            self.unreadable("etc/ld.so.preload", err)
            return
        self.stats["files_scanned"] += 1
        for i, raw in enumerate(text.splitlines(), 1):
            if _is_comment(raw):
                continue
            self.findings.append({
                "check": "ld-preload-entry", "severity": "high",
                "path": "etc/ld.so.preload", "line": i,
                "message": f"/etc/ld.so.preload contains '{raw.strip()[:80]}' "
                           "— a classic rootkit vector; rarely legitimate, "
                           "verify the library's origin.",
            })

    # ---- modules -------------------------------------------------------
    def scan_modules(self) -> None:
        found_any = False
        targets: "list[str]" = list(MODULE_FILES)
        p = self.root / "etc/modules-load.d"
        if p.is_dir():
            targets.extend(f.relative_to(self.root).as_posix()
                           for f in sorted(p.iterdir()) if f.is_file())
        for rel in targets:
            got = _read(self.root, rel)
            if got is None:
                continue
            found_any = True
            text, err = got
            if err:
                self.unreadable(rel, err)
                continue
            self.stats["files_scanned"] += 1
            for i, raw in enumerate(text.splitlines(), 1):
                if _is_comment(raw) or not raw.strip():
                    continue
                self.findings.append({
                    "check": "module-load-entry", "severity": "info",
                    "path": rel, "line": i,
                    "message": f"custom module '{raw.strip()[:60]}' "
                               "loaded at boot — baseline it.",
                })
        if found_any:
            self.stats["locations_found"] += 1

    # ---- PAM ------------------------------------------------------------
    def scan_pam(self) -> None:
        p = self.root / "etc/pam.d"
        if not p.is_dir():
            return
        found_any = False
        for f in sorted(p.iterdir()):
            if not f.is_file():
                continue
            rel = f.relative_to(self.root).as_posix()
            got = _read(self.root, rel)
            if got is None:
                continue
            found_any = True
            text, err = got
            if err:
                self.unreadable(rel, err)
                continue
            self.stats["files_scanned"] += 1
            for i, raw in enumerate(text.splitlines(), 1):
                if _is_comment(raw):
                    continue
                low = raw.lower()
                if "pam_exec.so" in low or "pam_script" in low:
                    self.findings.append({
                        "check": "pam-exec-hook", "severity": "medium",
                        "path": rel, "line": i,
                        "message": "pam_exec/pam_script hook in the PAM "
                                   f"configuration: {raw.strip()[:110]} — code "
                                   "runs at authentication; verify it.",
                    })
        if found_any:
            self.stats["locations_found"] += 1

    # ---- shell profile ---------------------------------------------------
    def scan_profiles(self) -> None:
        found_any = False
        targets: "list[str]" = list(PROFILE_FILES)
        p = self.root / "etc/profile.d"
        if p.is_dir():
            targets.extend(f.relative_to(self.root).as_posix()
                           for f in sorted(p.iterdir()) if f.is_file())
        for rel in targets:
            got = _read(self.root, rel)
            if got is None:
                continue
            found_any = True
            text, err = got
            if err:
                self.unreadable(rel, err)
                continue
            self.stats["files_scanned"] += 1
            for i, raw in enumerate(text.splitlines(), 1):
                if _is_comment(raw):
                    continue
                flags = _cmd_flags(raw.strip())
                if flags:
                    _flag_findings("profile", flags, rel, i,
                                   raw.strip(), self.findings)
        if found_any:
            self.stats["locations_found"] += 1


def scan(root_dir: Path) -> "tuple[list[dict], dict]":
    sc = _PersistScan(root_dir)
    sc.scan_cron()
    sc.scan_units()
    sc.scan_rc_local()
    sc.scan_authkeys()
    sc.scan_ld_preload()
    sc.scan_modules()
    sc.scan_pam()
    sc.scan_profiles()
    if sc.stats["locations_found"] == 0:
        sc.findings.append({
            "check": "collection-incomplete", "severity": "medium",
            "path": str(root_dir), "line": 0,
            "message": "NO persistence locations (cron/systemd/rc."
                       "local/authorized_keys/ld.so.preload/pam.d/"
                       "profile) found in the collection root — the collection "
                       "is incomplete; the result must NOT be read as 'clean'.",
        })
    return sc.findings, sc.stats


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Audit Linux persistence locations from a rootfs collection, "
                    "zero network.")
    ap.add_argument("--root", required=True,
                    help="forensic rootfs collection directory")
    ap.add_argument("--allow-path", action="append", default=[],
                    metavar="PREFIX",
                    help="ignore findings under this path prefix (can be "
                         "repeated); recorded in stats")
    ap.add_argument("--fail-on", default="medium",
                    choices=["info", "low", "medium", "high", "critical"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    root = Path(args.root)
    if not root.is_dir():
        print(json.dumps({
            "schema": SCHEMA,
            "error": f"collection root missing/not a directory: {root}",
        }), file=sys.stderr)
        return 2

    findings, stats = scan(root)

    allow = tuple(a.strip().rstrip("/") for a in args.allow_path
                  if a.strip())
    if allow:
        kept = []
        for f in findings:
            fp = str(f["path"]).rstrip("/")
            if any(fp == a or fp.startswith(a + "/") for a in allow):
                stats["allowed_filtered"] = \
                    stats.get("allowed_filtered", 0) + 1
                continue
            kept.append(f)
        findings = kept

    threshold = SEV_ORDER[args.fail_on]
    hit = [f for f in findings
           if SEV_ORDER.get(f["severity"], 0) >= threshold]

    notes = [
        "STATIC audit of a rootfs collection — run it on a copy (tar/image), "
        "not on a live host; live hosts need other incident response tools.",
        "the Windows side is win_persist_triage's scope; logs of executions that ALREADY "
        "ran (CRON/sudo) are linux_auth_triage's scope.",
        "in-memory only (no disk trace) is NOT covered — needs a "
        "memory dump (cf. the METHODS memory forensics section).",
        "collections without persistence locations are reported explicitly "
        "(collection-incomplete), never read as clean.",
    ]
    if stats.get("allowed_filtered"):
        notes.append(f"{stats['allowed_filtered']} findings filtered via "
                     "--allow-path — the filter is recorded, not hidden.")

    report = {
        "schema": SCHEMA,
        "stats": stats,
        "findings": sorted(
            findings,
            key=lambda f: (-SEV_ORDER.get(f["severity"], 0),
                           f["check"], f["path"], f["line"])),
        "notes": notes,
    }
    text_out = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text_out + "\n", encoding="utf-8")
    else:
        print(text_out)
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
