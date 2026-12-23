"""netdev_config_audit — IOS, Junos and iptables configurations."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import netdev_config_audit as m  # noqa: E402

IOS = """version 17.9
service password-encryption
hostname r1
aaa new-model
enable secret 9 $9$abc
username admin privilege 15 secret 9 $9$def
ip ssh version 2
no ip http server
snmp-server group G v3 priv
logging host 10.0.0.5
ntp server 10.0.0.6
ip access-list extended MGMT
 permit tcp 10.0.0.0 0.0.0.255 any eq 22
line vty 0 4
 access-class MGMT in
 exec-timeout 10 0
 transport input ssh
!
"""
JUNOS = "set system host-name j1\nset system services ssh protocol-version v2\nset system syslog host 10.0.0.5 any any\nset system ntp server 10.0.0.6\n"
IPT = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"


def _run(tmp_path, text):
    p, o = tmp_path / "c.txt", tmp_path / "o.json"
    p.write_text(text, encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--config", str(p), "--out", str(o)])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": []}
    return code, {f["check"] for f in d["findings"]}, d


@pytest.mark.parametrize("text", [IOS, JUNOS, IPT])
def test_hardened_configurations_are_clean(tmp_path, text):
    assert _run(tmp_path, text)[:2] == (0, set())


@pytest.mark.parametrize("want,old,new", [
    ("telnet-enabled", "transport input ssh", "transport input telnet ssh"), ("management-open-to-all", " access-class MGMT in\n", ""),
    ("weak-password-storage", "enable secret 9 $9$abc", "enable password 7 094F471A1A0A"),
    ("weak-password-storage", "secret 9 $9$def", "password 0 cisco"), ("web-management-http", "no ip http server", "ip http server"),
    ("snmp-community", "snmp-server group G v3 priv", "snmp-server community public RO"), ("no-remote-logging", "logging host 10.0.0.5\n", ""),
    ("no-time-source", "ntp server 10.0.0.6\n", ""), ("session-never-ends", "exec-timeout 10 0", "exec-timeout 0 0"),
    ("rule-allows-everything", " permit tcp 10.0.0.0 0.0.0.255 any eq 22", " permit ip any any"), ("old-ssh-version", "ip ssh version 2", "ip ssh version 1"),
    ("no-central-login", "aaa new-model\n", "")])
def test_ios_gaps(tmp_path, want, old, new):
    assert old in IOS
    assert _run(tmp_path, IOS.replace(old, new))[1] == {want}


def test_junos_and_iptables_gaps(tmp_path):
    assert "telnet-enabled" in _run(tmp_path, JUNOS + "set system services telnet\n")[1]
    assert "snmp-community" in _run(tmp_path, JUNOS + "set snmp community public authorization read-only\n")[1]
    assert "default-policy-accept" in _run(tmp_path, IPT.replace(":INPUT DROP", ":INPUT ACCEPT"))[1]
    assert "management-open-to-all" in _run(tmp_path, IPT.replace("-s 10.0.0.0/8 ", ""))[1]
    assert "rule-allows-everything" in _run(tmp_path, IPT.replace("COMMIT", "-A FORWARD -j ACCEPT\nCOMMIT"))[1]


def test_secrets_are_not_printed(tmp_path):
    d = _run(tmp_path, IOS.replace("snmp-server group G v3 priv", "snmp-server community S3cretName RW"))[2]
    assert "S3cretName" not in json.dumps(d) and d["findings"][0]["severity"] == "high"


def test_unknown_text_is_refused(tmp_path):
    assert _run(tmp_path, "hello world\n")[0] == 2
