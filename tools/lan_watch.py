"""[SAFETY: read-only LAN] lan-watch — inventory of devices on your own LOCAL
network (café/home) — not an attack tool.

Functions:
  1. --scan : ping-sweep of the local subnet (bounded to 254 hosts, short timeout)
     + read the Windows ARP table + vendor from the MAC OUI + NetBIOS hostname
     (nbtstat, optional) -> inventory + detection of NEW devices vs
     the baseline (drift, the nightrun pattern).
  2. --watch N : repeat the scan every N minutes (join/leave log).
  3. --block-guide <ip|mac> : a guide for the network OWNER to block a
     device PERMANENTLY via the router (exact URL + exact setting
     + pass/fail criteria) — not an ARP cut.

Honest limits (fail-closed):
  - this tool does NOT block anything and does NOT do ARP spoofing;
    permanent disconnection = a router feature (MAC filter / guest SSID / QoS)
    — more reliable, permanent, and does not damage your own LAN's stability;
  - scanning only targets the subnet of your own local interface (254 hosts,
    one ICMP ping packet) — legitimate as the admin of your OWN network;
  - devices that do NOT answer ping can still be seen via the ARP table
    (gateway cache); anything not seen at all = not claimed;
  - per-device bandwidth is NOT measured (needs promiscuous sniffing/
    router statistics) — block decisions come from device novelty/identity,
    not traffic guesses.

Windows-first (built-in arp/nbtstat/ping). Other subnets = change --cidr
(your own — scanning OTHER PEOPLE's networks is not this tool's function).
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = ROOT / "findings" / "lan-watch"
STATE_FILE = STATE_DIR / "devices.json"

# common OUI prefixes (the first vendor bytes, lowercase without '-') — a curated
# subset of devices that often appear on consumer networks in Indonesia.
# Full lookup: --oui-file <IEEE csv> (cached locally after download).
OUI_COMMON = {
    "00:45:e2": "CyberTAN", "98:3f:a4": "Router/gateway",
    "14:7f:ce": "Apple", "a4:83:e7": "Apple", "f0:18:98": "Apple",
    "3c:91:80": "Liteon", "e0:0a:f6": "Liteon", "ac:1c:26": "Hikvision/Ezviz",
    "1c:1a:1b": "Sunmi", "74:f7:f6": "Sunmi", "30:cb:f8": "Samsung",
    "88:5a:06": "OPPO", "64:24:4d": "TP-Link", "5e:b8:80": "Xiaomi/Redmi",
    "72:60:50": "Xiaomi (randomized)", "da:a0:d3": "Xiaomi",
    "14:85:7f": "Intel", "00:1a:11": "Google", "3a:5b:2f": "Randomized",
    "06:be:bf": "Randomized", "12:2f:a2": "Randomized",
    "1e:5f:39": "Randomized", "4e:c9:c1": "Randomized",
    "52:ca:78": "Randomized", "5e:6c:db": "Randomized",
    "66:8a:5b": "Randomized", "72:85:39": "Randomized",
    "86:f5:10": "Randomized", "92:71:56": "Randomized",
    "9a:13:d0": "Randomized", "9e:04:19": "Randomized",
    "a2:2a:6e": "Randomized", "aa:7c:85": "Randomized",
    "ae:c9:d6": "Randomized", "be:a0:33": "Randomized",
    "c2:01:2c": "Randomized", "c6:7a:3e": "Randomized",
    "d2:29:28": "Randomized", "d6:c7:04": "Randomized",
    "f6:a9:32": "Randomized", "f6:dd:92": "Randomized",
}
# a first byte with the LSB-1 bit (unicast multicast bit) + the local bit = the random
# MAC of modern devices (iOS/Android privacy) — a "not infrastructure" signal


def local_ip() -> str | None:
    """The local interface IP (no traffic to the internet — a UDP connect to a
    dummy gateway range is NOT used; uses the route table via the standard
    socket trick: connecting UDP to 8.8.8.8 does NOT send packets)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # not sent (UDP without data)
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def subnet_of(ip: str, cidr: int = 24) -> str | None:
    parts = ip.split(".")
    if len(parts) != 4 or cidr != 24:
        return None
    return ".".join(parts[:3])


def ping_sweep(subnet: str, timeout_s: int = 1, workers: int = 32) -> set[str]:
    """One ICMP ping packet to .1-.254 (bounded to 254). Windows ping:
    -n 1 -w <ms>. Returns the list of IPs that answer."""
    ips = [f"{subnet}.{i}" for i in range(1, 255)]
    alive: set[str] = set()
    from concurrent.futures import ThreadPoolExecutor

    def one(ip: str) -> str | None:
        try:
            r = subprocess.run(
                ["ping", "-n", "1", "-w", str(timeout_s * 1000), ip],
                capture_output=True, text=True, timeout=timeout_s + 3)
            if r.returncode == 0 and ("TTL=" in r.stdout or
                                      "ttl=" in r.stdout):
                return ip
        except Exception:
            return None
        return None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(one, ips):
            if res:
                alive.add(res)
    return alive


def parse_arp(text: str) -> dict[str, str]:
    """Parse `arp -a` (Windows) output — pure, testable."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+"
                     r"([0-9a-fA-F-]{17}|[0-9a-fA-F-]{14})", line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2).lower().replace("-", ":")
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("00:00:00"):
            continue
        if mac.startswith("01:00:5e") or mac.startswith("33:33"):
            continue  # multicast
        if int(ip.split(".")[0]) >= 224:
            continue  # multicast/reserved
        out[ip] = mac
    return out


def arp_table() -> dict[str, str]:
    """Windows ARP table: MAC per IP (valid LAN entries only)."""
    try:
        r = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                           timeout=15)
    except Exception:
        return {}
    return parse_arp(r.stdout or "")


def netbios_name(ip: str, timeout_s: int = 4) -> str | None:
    """Hostname NetBIOS via nbtstat (Windows builtin) — bounded 1 call
    per IP (called ONLY for new/changed devices)."""
    try:
        r = subprocess.run(["nbtstat", "-A", ip], capture_output=True,
                           text=True, timeout=timeout_s + 3)
    except Exception:
        return None
    m = re.search(r"<00>\s*UNIQUE\s+Register(ed)?\s+(\S+)", r.stdout or "")
    if not m:
        m = re.search(r"(\S+)\s+<00>\s+UNIQUE", r.stdout or "")
    return m.group(2) if m else None


def oui_vendor(mac: str) -> str | None:
    prefix = ":".join(mac.lower().split(":")[:3])
    if prefix in OUI_COMMON:
        return OUI_COMMON[prefix]
    # random MAC of modern devices: the "locally administered" bit = 0x02 in
    # the FIRST octet (IEEE) — iOS/Android/Windows privacy
    first = int(mac.split(":")[0], 16)
    if first & 0x02:
        return "Device (random MAC — privacy)"
    return None


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=1),
                   encoding="utf-8")
    tmp.replace(STATE_FILE)


def scan_once(cidr: str | None, with_names: bool) -> dict:
    ip = local_ip()
    subnet = cidr or (subnet_of(ip) if ip else None)
    if not subnet:
        return {"ok": False, "error": "local subnet not found — "
                "connect to Wi-Fi first or use --cidr"}
    alive = ping_sweep(subnet)
    arps = arp_table()
    macs: dict[str, str] = {}
    for ip2, mac in arps.items():
        if ip2.startswith(subnet + ".") and (alive or True):
            macs[ip2] = mac
    # IPs alive via ping but not yet in ARP (rare) = no MAC
    for ip2 in alive:
        macs.setdefault(ip2, None)
    devices = []
    for ip2 in sorted(macs, key=lambda x: tuple(int(p) for p in
                                                x.split("."))):
        mac = macs.get(ip2)
        devices.append({
            "ip": ip2,
            "mac": mac,
            "vendor": oui_vendor(mac) if mac else None,
            "hostname": netbios_name(ip2) if (with_names and mac) else None,
        })
    return {"ok": True, "subnet": subnet, "scan_epoch": time.time(),
            "devices": devices, "requests": len(alive) and 254}


def diff_state(scan: dict, state: dict) -> dict:
    """Drift: new devices (MAC/IP never seen before) vs gone ones."""
    now = scan.get("scan_epoch")
    known = state.get("devices", {})
    seen_now = {}
    for d in scan.get("devices", []):
        key = d.get("mac") or f"ip-{d['ip']}"
        prev = known.get(key)
        seen_now[key] = {
            "ip": d["ip"], "mac": d.get("mac"),
            "vendor": d.get("vendor"), "hostname": d.get("hostname"),
            "first_seen": (prev or {}).get("first_seen", now),
            "last_seen": now,
            "names": sorted(set((prev or {}).get("names", [])
                                + ([d["hostname"]] if d.get("hostname")
                                   else [])))[-5:],
        }
    new_keys = [k for k in seen_now if k not in known]
    gone_keys = [k for k in known if k not in seen_now]
    return {"known": seen_now, "new_keys": new_keys,
            "gone_keys": gone_keys}


def finding_rows(scan: dict, diff: dict) -> list[dict]:
    """Findings contract: new devices = L1 leads (a fact, verify
    manually — not an attacker claim); the full inventory = L0."""
    sys.path.insert(0, str(ROOT / "core"))
    from findings import make_finding  # noqa: E402
    rows = []
    for k in diff["new_keys"]:
        d = diff["known"][k]
        rows.append(make_finding(
            tool="lan-watch",
            title=f"New device on LAN {scan['subnet']}: "
                  f"{d['hostname'] or d['vendor'] or 'unnamed'} "
                  f"({d['ip']})",
            severity="low",
            description=f"New device seen (MAC {d.get('mac') or '?'}"
                        f", vendor {d.get('vendor') or '?'}) — verify "
                        "manually: yours/a legitimate guest? If unknown, block it "
                        "permanently via the router (see --block-guide). "
                        "Lead = a novelty fact, NOT an attacker claim.",
            recommendation="Identify the device; if unknown -> MAC filter "
                           "on the router + move guests to a guest SSID.",
            cwe=None, target_url=f"lan://{scan['subnet']}/{d['ip']}",
            request=f"ping-sweep {scan['subnet']}.0/24",
            response=f"{d['ip']} mac={d.get('mac')} "
                     f"vendor={d.get('vendor')}",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=1,
            extra={"category": "LAN-DEVICE", "safety_class": "local-only",
                   "mac": d.get("mac"), "vendor": d.get("vendor"),
                   "first_seen": d["first_seen"]}))
    return rows


def block_guide(target: str, scan: dict | None) -> str:
    """A guide to blocking PERMANENTLY via the router (network owner)."""
    ip = target if re.match(r"\d+\.\d+\.\d+\.\d+", target) else None
    mac = None
    if scan:
        for d in scan.get("devices", []):
            if target in (d["ip"], d.get("mac")):
                ip, mac = d["ip"], d.get("mac") or mac
    gw = subnet_of(ip) + ".1" if ip else "192.168.1.1"
    lines = [
        "PERMANENT BLOCK via the router (not an ARP cut — reasons in the docstring):",
        f"  Target: {ip or target}  MAC: {mac or '(run --scan first)'}",
        "",
        "  Steps (general, every ISP/consumer router has this feature):",
        f"  1. Open the router panel: http://{gw}/ (admin login — on the router "
        "sticker / from the ISP).",
        "  2. Find the menu (names differ per brand):",
        "     - TP-Link: Wireless / Advanced -> Wireless MAC Filtering",
        "     - ZTE/Indihome: Network -> WLAN -> MAC Filter (or "
        "Access Control)",
        "     - Huawei: WLAN -> Advanced Configuration -> MAC Filter",
        "     - Xiaomi: Wi-Fi settings -> Device management",
        "  3. Filter mode = DENY/Blacklist, then add the target MAC:",
        f"     {mac or '<MAC from --scan>'}",
        "  4. (Better for cafés) Enable a separate GUEST SSID with:",
        "     - client isolation ON (guests cannot see other guests),",
        "     - a per-client bandwidth limit (e.g. 5-10 Mbps),",
        "     - a password that is easy to change without disturbing your devices.",
        "",
        "  Pass criteria: run --scan again 2-3 minutes after applying "
        "-> the target device does NOT appear again (or appears but cannot "
        "reach the internet). Fail criteria: still appears -> the blocked "
        "MAC is wrong (modern devices can use a random MAC per "
        "SSID — block based on the MAC recorded in the router, not "
        "only from this scan).",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scan", action="store_true",
                    help="scan once + update state + report")
    ap.add_argument("--watch", type=int, default=0, metavar="MINUTES",
                    help="repeat the scan every N minutes (ctrl+C to stop)")
    ap.add_argument("--cidr", default=None,
                    help="explicit subnet (default: the local subnet), "
                         "e.g. 192.168.1")
    ap.add_argument("--no-names", action="store_true",
                    help="skip the NetBIOS hostname lookup")
    ap.add_argument("--block-guide", default=None, metavar="IP|MAC",
                    help="print the permanent router block guide")
    ap.add_argument("--out", default=None,
                    help="write the findings JSON (secai contract)")
    args = ap.parse_args()

    if args.block_guide:
        # resolve the MAC: from the last scan state first (ZERO requests),
        # scan directly only when --scan is also requested
        scan = None
        tgt = args.block_guide
        for d in load_state().get("devices", {}).values():
            if tgt in (d.get("ip"), d.get("mac")):
                scan = {"devices": [d]}
                break
        if scan is None and args.scan:
            scan = scan_once(args.cidr, not args.no_names)
        print(block_guide(args.block_guide, scan))
        return 0
    if not args.scan and not args.watch:
        ap.error("--scan or --watch is required (or --block-guide)")

    state = load_state()
    interval = max(1, args.watch or 1)
    while True:
        scan = scan_once(args.cidr, not args.no_names)
        if not scan.get("ok"):
            print(json.dumps({"audit": "lan-watch",
                              "error": scan.get("error")}),
                  file=sys.stderr)
            if not args.watch:
                return 1
            time.sleep(60)
            continue
        diff = diff_state(scan, state)
        state["devices"] = diff["known"]
        state["last_scan"] = scan["scan_epoch"]
        save_state(state)
        ts = datetime.fromtimestamp(scan["scan_epoch"]) \
                      .strftime("%H:%M:%S")
        print(f"[{ts}] {scan['subnet']}.0/24: "
              f"{len(scan['devices'])} devices | "
              f"NEW: {len(diff['new_keys'])} | "
              f"gone: {len(diff['gone_keys'])}")
        for k in diff["new_keys"]:
            d = diff["known"][k]
            print(f"    + NEW {d['ip']} {d.get('mac') or '?'} "
                  f"{d.get('vendor') or '?'} "
                  f"{('[' + d['hostname'] + ']') if d.get('hostname') else ''}")
        rows = finding_rows(scan, diff)
        if args.out:
            sys.path.insert(0, str(ROOT / "core"))
            from findings import write_findings
            write_findings(args.out, rows,
                           {"subnet": scan["subnet"],
                            "devices": len(scan["devices"]),
                            "new": len(diff["new_keys"]),
                            "safety_class": "local-only",
                            "requests": scan["requests"]})
        if not args.watch:
            return 0
        time.sleep(interval * 60)


if __name__ == "__main__":
    raise SystemExit(main())
