"""test_wave15_device_tools — blocklist_export, remote_access_triage,
ble_tracker_triage, share_safe_report (zero network, synthetic fixtures)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"


def _run(tool: str, *args: str) -> tuple[int, str, str]:
    proc = subprocess.run([sys.executable, str(TOOLS / tool), *args],
                          capture_output=True, text=True, timeout=120)
    return proc.returncode, proc.stdout, proc.stderr


def _iocs(tmp: Path) -> Path:
    p = tmp / "iocs.tsv"
    p.write_text(
        "c2.evil.example\tcc\tprimary\tr\n"
        "a.c2.evil.example\tcc\tprimary\tr\n"
        "ads.example\tdelivery\tprimary\tr\n"
        "old.example\thistorical\tsecondary\tr\n"
        "signed-driver.example\tvuln-driver\tsecondary\tr\n"
        "cdn.mine.example\tdelivery\tprimary\tr\n"
        "google.com\tdelivery\tprimary\tr\n"
        "185.100.87.41\tcandiru-ip\tprimary\tr\n"
        "10.1.2.3\tcandiru-ip\tprimary\tr\n"
        + "d" * 64 + "\tsample\tprimary\tr\n", encoding="utf-8")
    return p


# --- blocklist_export ------------------------------------------------------

def test_blocklist_formats_and_safety(tmp_path):
    allow = tmp_path / "allow.txt"
    allow.write_text("mine.example\n", encoding="utf-8")
    out = tmp_path / "bl"
    rc, stdout, err = _run("blocklist_export.py", "--no-default-iocs",
                           "--iocs", str(_iocs(tmp_path)), "--exclude",
                           str(allow), "--out-dir", str(out), "--json",
                           *sum((["--format", f] for f in (
                               "hosts", "dnsmasq", "unbound", "rpz",
                               "adblock", "domains", "ips", "stix",
                               "misp")), []))
    assert rc == 0, err
    summary = json.loads(stdout)
    hosts = (out / "secai-hosts.txt").read_text(encoding="utf-8")
    dnsmasq = (out / "secai-dnsmasq.conf").read_text(encoding="utf-8")
    # hosts writes every name; dnsmasq drops children whose parent is blocked
    assert "0.0.0.0 a.c2.evil.example" in hosts
    assert "address=/c2.evil.example/0.0.0.0" in dnsmasq
    assert "a.c2.evil.example" not in dnsmasq
    for absent in ("old.example", "signed-driver.example",
                   "cdn.mine.example", "google.com"):
        assert absent not in hosts, absent
    ips = (out / "secai-ips.txt").read_text(encoding="utf-8")
    assert "185.100.87.41" in ips and "10.1.2.3" not in ips
    rpz = (out / "secai-rpz.zone").read_text(encoding="utf-8")
    assert "*.c2.evil.example CNAME ." in rpz
    assert "32.41.87.100.185.rpz-ip CNAME ." in rpz
    assert "||ads.example^" in (out / "secai-adblock.txt").read_text(
        encoding="utf-8")
    stix = json.loads((out / "secai-stix.json").read_text(encoding="utf-8"))
    pats = [o["pattern"] for o in stix["objects"]]
    assert "[domain-name:value = 'c2.evil.example']" in pats
    assert any("SHA-256" in p for p in pats)
    misp = json.loads((out / "secai-misp.json").read_text(encoding="utf-8"))
    assert {a["type"] for a in misp["Event"]["Attribute"]} >= {
        "domain", "ip-dst", "sha256"}
    assert any("historical" in n for n in summary["notes"])


def test_blocklist_historical_opt_in_and_roundtrip(tmp_path):
    out = tmp_path / "x.txt"
    rc, _, err = _run("blocklist_export.py", "--no-default-iocs", "--iocs",
                      str(_iocs(tmp_path)), "--format", "domains",
                      "--include-historical", "--out", str(out))
    assert rc == 0, err
    assert "old.example" in out.read_text(encoding="utf-8")
    # the STIX output can be read back by the indicator engine
    stix = tmp_path / "b.json"
    _run("blocklist_export.py", "--no-default-iocs", "--iocs",
         str(_iocs(tmp_path)), "--format", "stix", "--out", str(stix))
    sys.path.insert(0, str(TOOLS))
    import spyware_ioc_triage as sit
    ioc, _ = sit.load_iocs([stix])
    assert "c2.evil.example" in ioc.by_type["domain"]


def test_blocklist_errors(tmp_path):
    rc, _, err = _run("blocklist_export.py", "--no-default-iocs", "--iocs",
                      str(_iocs(tmp_path)), "--format", "hosts", "--format",
                      "ips", "--out", str(tmp_path / "x"))
    assert rc == 2 and "--out-dir" in err
    only_bad = tmp_path / "bad.tsv"
    only_bad.write_text("x.example\tvuln-driver\tprimary\tr\n",
                        encoding="utf-8")
    rc, _, err = _run("blocklist_export.py", "--no-default-iocs", "--iocs",
                      str(only_bad), "--format", "hosts")
    assert rc == 2 and "zero exportable indicators" in err


def test_default_set_exports():
    rc, stdout, err = _run("blocklist_export.py", "--format", "dnsmasq")
    assert rc == 0, err
    assert stdout.count("address=/") > 100


# --- remote_access_triage ---------------------------------------------------

NETSTAT = """
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1100
  TCP    127.0.0.1:5900         0.0.0.0:0              LISTENING       2200
  TCP    0.0.0.0:23             0.0.0.0:0              LISTENING       3300
  TCP    [::]:5985              [::]:0                 LISTENING       4
  TCP    192.168.1.5:50000      93.184.216.34:443      ESTABLISHED     5
"""
SS = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=9,fd=3))\n"


def test_remote_access_full(tmp_path):
    files = {
        "listening": NETSTAT, "processes":
        "Image Name   PID\nAnyDesk.exe   812\nexplorer.exe 900\n",
        "services": "SERVICE_NAME: TeamViewer\nSERVICE_NAME: Spooler\n",
        "programs": "Name,Version\nRustDesk,1.3\nNotepad++,8\n",
    }
    args = []
    for k, v in files.items():
        p = tmp_path / f"{k}.txt"
        p.write_text(v, encoding="utf-8")
        args += [f"--{k}", str(p)]
    rc, stdout, err = _run("remote_access_triage.py", *args, "--json")
    assert rc == 1, err
    data = json.loads(stdout)
    got = {(f["check"], f.get("tool") or f.get("port")) for f in
           data["findings"]}
    assert ("remote-tool-running", "anydesk") in got
    assert ("remote-tool-service", "teamviewer") in got
    assert ("remote-tool-installed", "rustdesk") in got
    assert ("listen-remote-desktop", 3389) in got
    assert ("listen-telnet", 23) in got
    assert ("listen-remote-shell", 5985) in got
    # loopback VNC is not reported
    assert ("listen-remote-desktop", 5900) not in got
    assert data["verdict"] == "lead"


def test_remote_access_allow_and_incomplete(tmp_path):
    p = tmp_path / "ps.txt"
    p.write_text("USER PID CMD\nme 1 /usr/bin/anydesk --service\n",
                 encoding="utf-8")
    rc, stdout, _ = _run("remote_access_triage.py", "--processes", str(p),
                         "--allow", "anydesk", "--json")
    data = json.loads(stdout)
    assert data["findings"] == []
    assert rc == 3 and data["verdict"] == "incomplete"
    ss = tmp_path / "ss.txt"
    ss.write_text(SS, encoding="utf-8")
    rc, stdout, _ = _run("remote_access_triage.py", "--listening", str(ss),
                         "--json")
    assert json.loads(stdout)["findings"][0]["port"] == 22


def test_remote_access_errors(tmp_path):
    rc, _, err = _run("remote_access_triage.py")
    assert rc == 2
    p = tmp_path / "x.txt"
    p.write_text("x", encoding="utf-8")
    rc, _, err = _run("remote_access_triage.py", "--processes", str(p),
                      "--allow", "nope")
    assert rc == 2 and "unknown --allow" in err


# --- ble_tracker_triage -----------------------------------------------------

AIRTAG_SEPARATED = "4c00" + "12" + "19" + "10" + "ab" * 24
AIRTAG_NEARBY = "4c00" + "12" + "02" + "0001"


def test_ble_following_and_nearby(tmp_path):
    home = tmp_path / "home.jsonl"
    office = tmp_path / "office.csv"
    rows = [
        {"time": "2026-12-01T08:00:00Z", "address": "AA:AA:AA:00:00:01",
         "manufacturer": AIRTAG_SEPARATED, "rssi": -60},
        {"time": "2026-12-01T08:05:00Z", "address": "BB:BB:BB:00:00:02",
         "manufacturer": AIRTAG_NEARBY, "rssi": -80},
        {"time": "2026-12-01T08:10:00Z", "address": "CC:CC:CC:00:00:03",
         "service_data": {"0000fd5a-0000-1000-8000-00805f9b34fb": "01"}},
        {"time": "2026-12-01T08:11:00Z", "address": "DD:DD:DD:00:00:04",
         "manufacturer": "0600" + "0109"},  # Microsoft — not a tracker
    ]
    home.write_text("\n".join(json.dumps(r) for r in rows),
                    encoding="utf-8")
    office.write_text(
        "timestamp,address,manufacturer\n"
        f"2026-12-01T09:40:00Z,AA:AA:AA:00:00:01,{AIRTAG_SEPARATED}\n"
        "2026-12-01T09:41:00Z,EE:EE:EE:00:00:05,\n", encoding="utf-8")
    rc, stdout, err = _run("ble_tracker_triage.py", "--scan", str(home),
                           "--scan", str(office), "--json")
    assert rc == 1, err
    data = json.loads(stdout)
    by = {f["address"]: f for f in data["findings"]}
    follow = by["aa:aa:aa:00:00:01"]
    assert follow["check"] == "tracker-following"
    assert follow["tracker"] == "apple-findmy-separated"
    assert follow["locations"] == ["home", "office"]
    assert by["bb:bb:bb:00:00:02"]["tracker"] == "apple-findmy-nearby"
    assert by["bb:bb:bb:00:00:02"]["severity"] == "low"
    assert by["cc:cc:cc:00:00:03"]["tracker"] == "samsung-smarttag"
    assert "dd:dd:dd:00:00:04" not in by
    assert data["stats"]["trackers"] == 3


def test_ble_recurring_below_threshold(tmp_path):
    p = tmp_path / "walk.json"
    p.write_text(json.dumps([
        {"ts": 1764576000, "mac": "11:22:33:44:55:66",
         "service_uuids": ["FEED"]},
        {"ts": 1764576600, "mac": "11:22:33:44:55:66",
         "service_uuids": ["FEED"]},
    ]), encoding="utf-8")
    rc, stdout, _ = _run("ble_tracker_triage.py", "--scan", str(p), "--json")
    f = json.loads(stdout)["findings"][0]
    assert f["tracker"] == "tile" and f["check"] == "tracker-recurring"
    assert rc == 0


def test_ble_empty_is_error(tmp_path):
    p = tmp_path / "e.csv"
    p.write_text("address\n", encoding="utf-8")
    rc, _, err = _run("ble_tracker_triage.py", "--scan", str(p))
    assert rc == 2 and "zero BLE records" in err


# --- share_safe_report ------------------------------------------------------

def test_share_safe_strips_sensitive_values(tmp_path):
    rep = {
        "schema": "secai.spyware-ioc-triage/1", "verdict": "lead",
        "findings": [
            {"check": "browser-history", "severity": "high", "tier": "cc",
             "type": "domain", "indicator": "c2.evil.example",
             "location": "C:\\Users\\victim\\History",
             "evidence": "https://c2.evil.example/?u=victim@mail.example",
             "message": "found at 185.100.87.41"},
            {"check": "browser-history", "severity": "high", "tier": "cc",
             "type": "domain", "indicator": "c2.evil.example"},
        ],
        "coverage": {"C:\\Users\\victim\\History": "sqlite: checked",
                     "/home/v/dns.log": "text: UNKNOWN"},
    }
    ble = {"schema": "secai.ble-tracker-triage/1", "verdict": "lead",
           "findings": [{"check": "tracker-following", "severity": "high",
                         "tracker": "apple-findmy-separated",
                         "address": "aa:aa:aa:00:00:01"}]}
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps(rep), encoding="utf-8")
    b.write_text(json.dumps(ble), encoding="utf-8")
    out = tmp_path / "share.json"
    rc, stdout, err = _run("share_safe_report.py", "--report", str(a),
                           "--report", str(b), "--out", str(out))
    assert rc == 0, err
    text = out.read_text(encoding="utf-8")
    for secret in ("c2.evil.example", "victim", "185.100.87.41",
                   "aa:aa:aa", "History", "dns.log"):
        assert secret not in text, secret
    data = json.loads(text)
    assert data["verdict"] == "lead"
    f0 = data["reports"][0]["findings"][0]
    assert f0 == {"check": "browser-history", "severity": "high",
                  "tier": "cc", "type": "domain", "count": 2}
    kinds = {(c["kind"], c["status"]) for c in
             data["reports"][0]["coverage"]}
    assert kinds == {("sqlite", "checked"), ("text", "unknown")}


def test_share_safe_rejects_non_report(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("{}", encoding="utf-8")
    rc, _, err = _run("share_safe_report.py", "--report", str(p))
    assert rc == 2 and "not a secai report" in err
