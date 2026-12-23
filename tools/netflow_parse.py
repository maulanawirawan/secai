"""[SAFETY: read-only] netflow_parse — NetFlow v5 parser + traffic anomaly
detection (scan / exfil / beacon).

Mechanism:
  - header 24B (version=5, count, sys_uptime, unix_secs/nsecs,
    flow_sequence, engine, sampling) + record 48B per flow
  - absolute flow time = unix_secs*1000 + nsecs/1e6 - (sys_uptime -
    first) — used for interval-based beacon detection
  - aggregates per source/destination host: flows, unique destination hosts, unique
    destination ports, bytes out/in
  - anomaly heuristics (configurable thresholds, evidence included):
      * scan   : 1 source host reaches >= --scan-ports destination ports
                 OR >= --scan-hosts destination hosts
      * exfil  : total bytes out >= --exfil-bytes from one source
      * beacon : >= --beacon-min flows to the same (src,dst,port),
                 relatively regular start-to-start intervals (stdev <= 2s)

Fail-closed: empty file / not NetFlow v5 -> exit 2. Invalid datagrams
in the middle of the file are NOT hidden — parsing stops there, the offset
and remaining bytes are recorded in the output (packet_malformed_tail).

Usage:
  python tools/netflow_parse.py --flows capture.netflow --out nf.json
  python tools/netflow_parse.py --flows capture.netflow --scan-ports 10
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
from pathlib import Path

SCHEMA = "secai.netflow-parse/1"

HEADER_LEN = 24
RECORD_LEN = 48
VERSION = 5

HEADER = struct.Struct("!HHIIIIBBH")
RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")  # 48 bytes v5


def _ip(n: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", n))


def parse_datagram(buf: bytes, base_flow_seq: int) -> tuple[list[dict],
                                                            int]:
    """Parse one v5 datagram -> (flows, header_dict)."""
    if len(buf) < HEADER_LEN:
        raise ValueError("datagram shorter than the 24B header")
    (version, count, uptime, secs, nsecs, seq, etype, eid,
     sampling) = HEADER.unpack_from(buf, 0)
    if version != VERSION:
        raise ValueError(f"not NetFlow v5 (version={version})")
    need = HEADER_LEN + count * RECORD_LEN
    if len(buf) < need:
        raise ValueError(f"truncated datagram: needs {need}B, has {len(buf)}B")
    flows: list[dict] = []
    for i in range(count):
        (src, dst, nh, inp, outp, pkts, octets, first, last, sport,
         dport, _pad1, tcpf, prot, tos, sas, das, smask, dmask,
         _pad2) = RECORD.unpack_from(buf, HEADER_LEN + i * RECORD_LEN)
        start_ms = (secs * 1000 + nsecs // 1_000_000
                    - (uptime - first))
        dur_ms = max(0, last - first)
        flows.append({
            "src": _ip(src), "dst": _ip(dst), "nexthop": _ip(nh),
            "in_if": inp, "out_if": outp,
            "packets": pkts, "bytes": octets,
            "start_ms": start_ms, "duration_ms": dur_ms,
            "src_port": sport, "dst_port": dport,
            "tcp_flags": tcpf, "proto": prot,
            "src_as": sas, "dst_as": das,
            "src_mask": smask, "dst_mask": dmask,
        })
    return flows, count


def _mean_std(vals: list[float]) -> tuple[float, float]:
    if len(vals) < 2:
        return (vals[0] if vals else 0.0), 0.0
    m = sum(vals) / len(vals)
    var = sum((v - m) ** 2 for v in vals) / (len(vals) - 1)
    return m, var ** 0.5


def analyze(flows: list[dict], scan_ports: int, scan_hosts: int,
            exfil_bytes: int, beacon_min: int) -> list[dict]:
    """Anomaly heuristics — every flag comes with evidence, fail-closed
    (no evidence = not reported)."""
    anomalies: list[dict] = []
    per_src: dict[str, dict] = {}
    for f in flows:
        s = per_src.setdefault(f["src"], {
            "flows": 0, "bytes_out": 0, "dst_hosts": set(),
            "dst_ports": set()})
        s["flows"] += 1
        s["bytes_out"] += f["bytes"]
        s["dst_hosts"].add(f["dst"])
        s["dst_ports"].add(f["dst_port"])

    for src, s in sorted(per_src.items()):
        if len(s["dst_ports"]) >= scan_ports:
            anomalies.append({
                "type": "port-scan", "src": src,
                "detail": f"{len(s['dst_ports'])} unique destination ports "
                          "(>= threshold)", "evidence": {
                              "dst_ports_unique": len(s["dst_ports"]),
                              "sample": sorted(s["dst_ports"])[:20]}})
        if len(s["dst_hosts"]) >= scan_hosts:
            anomalies.append({
                "type": "host-sweep", "src": src,
                "detail": f"{len(s['dst_hosts'])} unique destination hosts "
                          "(>= threshold)", "evidence": {
                              "dst_hosts_unique": len(s["dst_hosts"])}})
        if s["bytes_out"] >= exfil_bytes:
            anomalies.append({
                "type": "exfil-candidate", "src": src,
                "detail": f"total {s['bytes_out']} bytes out "
                          "(>= threshold)", "evidence": {
                              "bytes_out": s["bytes_out"],
                              "flows": s["flows"]}})

    groups: dict[tuple, list[int]] = {}
    for f in flows:
        groups.setdefault((f["src"], f["dst"], f["dst_port"]),
                          []).append(f["start_ms"])
    for (src, dst, dport), starts in sorted(groups.items()):
        if len(starts) < beacon_min:
            continue
        starts = sorted(starts)
        intervals = [b - a for a, b in zip(starts, starts[1:])
                     if b > a]
        if not intervals:
            continue
        mean, std = _mean_std([float(x) for x in intervals])
        if std <= 2000.0:  # regular: stdev <= 2 seconds
            anomalies.append({
                "type": "beacon-candidate", "src": src, "dst": dst,
                "detail": f"{len(starts)} flows to port {dport}, "
                          f"mean interval {mean/1000:.1f}s "
                          f"(stdev {std/1000:.2f}s <= 2s)",
                "evidence": {"flows": len(starts),
                             "interval_mean_ms": round(mean, 1),
                             "interval_stdev_ms": round(std, 1)}})
    return anomalies


def scan_file(path: Path, scan_ports: int = 20, scan_hosts: int = 10,
              exfil_bytes: int = 100 * 1024 * 1024,
              beacon_min: int = 5) -> dict:
    data = path.read_bytes()
    if not data:
        raise ValueError("empty file")
    flows: list[dict] = []
    packets = 0
    off = 0
    tail_note = ""
    while off < len(data):
        if len(data) - off < HEADER_LEN:
            tail_note = f"{len(data) - off} bytes left (less than a header)"
            break
        try:
            nf, count = parse_datagram(data[off:], len(flows))
        except ValueError as exc:
            if not flows:
                raise
            tail_note = (f"stopped at offset {off}: {exc}; "
                         f"{len(data) - off} remaining bytes not parsed")
            break
        flows.extend(nf)
        packets += 1
        off += HEADER_LEN + count * RECORD_LEN

    bytes_total = sum(f["bytes"] for f in flows)
    pkts_total = sum(f["packets"] for f in flows)
    anomalies = analyze(flows, scan_ports, scan_hosts, exfil_bytes,
                        beacon_min)
    out: dict = {
        "schema": SCHEMA,
        "file": str(path),
        "netflow_packets": packets,
        "flows": len(flows),
        "bytes_total": bytes_total,
        "packets_total": pkts_total,
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "read_only": True,
    }
    if tail_note:
        out["packet_malformed_tail"] = tail_note
    if len(data) > 0 and packets == 0:
        raise ValueError("no valid NetFlow v5 datagram")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="NetFlow v5 parser + anomaly detection "
                    "(read-only, ZERO network)")
    ap.add_argument("--flows", required=True,
                    help="raw NetFlow v5 datagram file (concatenated "
                         "payload UDP export)")
    ap.add_argument("--scan-ports", type=int, default=20,
                    help="threshold of unique destination ports per source (default 20)")
    ap.add_argument("--scan-hosts", type=int, default=10,
                    help="threshold of unique destination hosts per source (default 10)")
    ap.add_argument("--exfil-bytes", type=int,
                    default=100 * 1024 * 1024,
                    help="threshold of bytes out per source (default 100MB)")
    ap.add_argument("--beacon-min", type=int, default=5,
                    help="minimum flows for a beacon candidate (default 5)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.flows)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    try:
        result = scan_file(path, args.scan_ports, args.scan_hosts,
                           args.exfil_bytes, args.beacon_min)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
