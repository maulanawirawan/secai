"""test_androidqf_triage — triage of synthetic AndroidQF folders, zero network.
Fixture: packages.json (system app, Play app, sideloaded app), settings,
getprop, selinux, root_binaries, processes, dumpsys."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
APK_SHA = "c" * 64


def _iocs(tmp: Path) -> Path:
    p = tmp / "iocs.txt"
    p.write_text(f"package:com.evil.spy\nprocess:evild\n"
                 f"sha256:{APK_SHA}\nc2-host.example\n", encoding="utf-8")
    return p


def _acq(tmp: Path, *, spy: bool = True, posture_bad: bool = True,
         drop: tuple[str, ...] = ()) -> Path:
    d = tmp / "acq"
    d.mkdir()
    pkgs = [
        {"name": "com.android.settings", "system": True, "third_party": False,
         "files": [{"path": "/system/priv-app/Settings/Settings.apk"}]},
        {"name": "com.whatsapp", "installer": "com.android.vending",
         "third_party": True, "files": [{"path": "/data/app/w/base.apk"}]},
        {"name": "com.flashlight.free", "installer": "",
         "third_party": True, "files": [{"path": "/data/app/f/base.apk"}]},
    ]
    if spy:
        pkgs.append({"name": "com.evil.spy", "installer": "",
                     "third_party": True,
                     "files": [{"path": "/data/app/e/base.apk",
                                "sha256": APK_SHA}]})
    files = {
        "packages.json": json.dumps(pkgs),
        "settings_secure.txt": (
            "enabled_accessibility_services=com.flashlight.free/.Svc:"
            "com.whatsapp/.A11y\n"
            "enabled_notification_listeners=com.flashlight.free/.N\n"
            "install_non_market_apps=1\n") if posture_bad else
        "enabled_accessibility_services=\n",
        "settings_global.txt": ("package_verifier_enable=0\nadb_enabled=1\n"
                                if posture_bad else
                                "package_verifier_enable=1\n"),
        "getprop.txt": ("[ro.debuggable]: [1]\n[ro.secure]: [1]\n"
                        "[ro.build.version.security_patch]: [2024-01-05]\n"
                        if posture_bad else
                        "[ro.debuggable]: [0]\n[ro.secure]: [1]\n"
                        "[ro.build.version.security_patch]: [2026-11-01]\n"),
        "selinux.txt": "Permissive\n" if posture_bad else "Enforcing\n",
        "root_binaries.json": json.dumps(
            ["/system/xbin/su"] if posture_bad else []),
        "processes.txt": ("USER PID PPID NAME\nroot 1 0 init\n"
                          + ("u0_a9 900 1 evild\n" if spy else "")),
        "dumpsys.txt": ("Connectivity: dns c2-host.example\n" if spy
                        else "nothing\n"),
    }
    for name, body in files.items():
        if name not in drop:
            (d / name).write_text(body, encoding="utf-8")
    return d


def _run(*args: str) -> tuple[int, dict | None, str]:
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "androidqf_triage.py"), *args,
         "--as-of", "2026-12-01", "--json"],
        capture_output=True, text=True, timeout=120)
    data = json.loads(proc.stdout) if proc.stdout.strip() else None
    return proc.returncode, data, proc.stderr


def _checks(data: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for f in data["findings"]:
        out.setdefault(f["check"], []).append(f)
    return out


def test_spy_and_posture_findings(tmp_path):
    acq = _acq(tmp_path)
    rc, data, err = _run("--dir", str(acq), "--no-default-iocs",
                         "--iocs", str(_iocs(tmp_path)))
    assert rc == 1, err
    c = _checks(data)
    assert c["ioc-package"][0]["package"] == "com.evil.spy"
    assert c["ioc-apk-hash"][0]["hash"] == APK_SHA
    assert c["ioc-process"][0]["process"] == "evild"
    assert c["ioc-artifact-text"][0]["severity"] in ("low", "medium", "high")
    # accessibility: sideload = high, Play app = medium
    acc = {f["package"]: (f["check"], f["severity"])
           for f in c["accessibility-sideloaded"] +
           c["accessibility-thirdparty"]}
    assert acc["com.flashlight.free"] == ("accessibility-sideloaded", "high")
    assert acc["com.whatsapp"] == ("accessibility-thirdparty", "medium")
    assert c["notification-listener-sideloaded"][0]["severity"] == "high"
    for name in ("play-protect-off", "adb-enabled", "unknown-sources-on",
                 "selinux-permissive", "root-present", "build-insecure",
                 "patch-old"):
        assert name in c, name
    # system apps & Play apps are not counted as sideloads
    side = {f["package"] for f in c["sideloaded-app"]}
    assert side == {"com.flashlight.free", "com.evil.spy"}
    assert data["verdict"] == "lead"


def test_clean_device_exit_zero(tmp_path):
    acq = _acq(tmp_path, spy=False, posture_bad=False)
    rc, data, err = _run("--dir", str(acq), "--no-default-iocs",
                         "--iocs", str(_iocs(tmp_path)))
    checks = set(_checks(data))
    # only the sideload inventory (low) remains — not an alarm
    assert checks <= {"sideloaded-app"}, checks
    assert rc == 0, err
    assert data["verdict"] == "no-known-indicators"


def test_missing_required_source_is_incomplete(tmp_path):
    acq = _acq(tmp_path, spy=False, posture_bad=False,
               drop=("settings_secure.txt",))
    rc, data, _ = _run("--dir", str(acq), "--no-default-iocs",
                       "--iocs", str(_iocs(tmp_path)))
    assert rc == 3
    assert data["verdict"] == "incomplete"
    assert data["coverage"]["settings_secure"].startswith("UNKNOWN")


def test_trusted_installer_flag(tmp_path):
    acq = _acq(tmp_path, spy=False, posture_bad=False)
    pk = json.loads((acq / "packages.json").read_text(encoding="utf-8"))
    pk[2]["installer"] = "com.example.enterprise.store"
    (acq / "packages.json").write_text(json.dumps(pk), encoding="utf-8")
    _rc, data, _ = _run("--dir", str(acq), "--no-default-iocs",
                        "--iocs", str(_iocs(tmp_path)),
                        "--trusted-installer",
                        "com.example.enterprise.store")
    assert "sideloaded-app" not in _checks(data)


def test_not_an_acquisition_exit_2(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    rc, _, err = _run("--dir", str(empty), "--no-default-iocs",
                      "--iocs", str(_iocs(tmp_path)))
    assert rc == 2 and "AndroidQF" in err
