"""vpn_config_audit — WireGuard, OpenVPN and IPsec configurations."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import vpn_config_audit as m  # noqa: E402

WG = ("[Interface]\nPrivateKey = aaaa\nAddress = 10.9.0.1/24\nListenPort = 51820\n\n[Peer]\nPublicKey = b\nPresharedKey = c\n"
      "AllowedIPs = 10.9.0.2/32\n\n[Peer]\nPublicKey = d\nPresharedKey = e\nAllowedIPs = 10.9.0.3/32\n")
OVPN = ("client\nremote vpn.own.test 1194\ndata-ciphers AES-256-GCM\nauth SHA256\nremote-cert-tls server\ntls-version-min 1.2\ntls-crypt ta.key\n")
SRV = "server 10.8.0.0 255.255.255.0\ndata-ciphers AES-256-GCM\nauth SHA256\ntls-version-min 1.2\ntls-crypt ta.key\nremote-cert-tls client\n"
IPSEC = "conn site\n  keyexchange=ikev2\n  ike=aes256gcm16-prfsha384-ecp384!\n  esp=aes256gcm16-ecp384!\n  leftauth=pubkey\n  rightauth=pubkey\n"


def _run(tmp_path, text, name="c.conf"):
    p, o = tmp_path / name, tmp_path / "o.json"
    p.write_text(text, encoding="utf-8")
    o.unlink(missing_ok=True)
    code = m.main(["--config", str(p), "--out", str(o)])
    d = json.loads(o.read_text(encoding="utf-8")) if o.exists() else {"findings": []}
    return code, {f["check"] for f in d["findings"]}, d


@pytest.mark.parametrize("text", [WG, OVPN, SRV, IPSEC])
def test_hardened_configurations_are_clean(tmp_path, text):
    assert _run(tmp_path, text)[:2] == (0, set())


@pytest.mark.parametrize("base,old,new,want", [
    (WG, "AllowedIPs = 10.9.0.3/32", "AllowedIPs = 10.9.0.0/24", "overlapping-peers"),
    (WG, "AllowedIPs = 10.9.0.3/32", "AllowedIPs = 0.0.0.0/0", "server-accepts-any-source"),
    (OVPN, "remote-cert-tls server\n", "", "server-certificate-not-checked"),
    (OVPN, "data-ciphers AES-256-GCM", "cipher BF-CBC", "weak-cipher"), (OVPN, "auth SHA256", "auth none", "weak-integrity"),
    (OVPN, "tls-version-min 1.2", "tls-version-min 1.0", "old-tls-version"), (OVPN, "tls-crypt ta.key\n", "comp-lzo\ntls-crypt ta.key\n", "compression-on"),
    (SRV, "remote-cert-tls client\n", "verify-client-cert none\n", "client-certificate-optional"),
    (SRV, "auth SHA256\n", "auth SHA256\nmanagement 0.0.0.0 7505\n", "management-port-open"), (SRV, "auth SHA256\n", "auth SHA256\nduplicate-cn\n", "shared-certificates-allowed"),
    (IPSEC, "aes256gcm16-prfsha384-ecp384!\n  esp", "3des-sha1-modp1024!\n  esp", "weak-cipher"),
    (IPSEC, "keyexchange=ikev2", "keyexchange=ikev1\n  aggressive=yes", "aggressive-mode"), (IPSEC, "keyexchange=ikev2", "keyexchange=ikev1", "old-key-exchange"),
    (IPSEC, "leftauth=pubkey\n  rightauth=pubkey", "authby=secret", "shared-key-login")])
def test_gaps(tmp_path, base, old, new, want):
    assert old in base
    assert want in _run(tmp_path, base.replace(old, new))[1]


def test_keys_are_not_printed_and_garbage_is_refused(tmp_path):
    d = _run(tmp_path, WG.replace("AllowedIPs = 10.9.0.3/32", "AllowedIPs = 0.0.0.0/0"))[2]
    assert "aaaa" not in json.dumps(d)
    assert _run(tmp_path, "nothing here\n")[0] == 2
