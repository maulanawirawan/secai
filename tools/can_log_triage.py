"""[SAFETY: read-only] can_log_triage — OFFLINE triage of vehicle network
(CAN bus) logs. NO network and no bus access.

Input: --log FILE in candump format, `(1700000000.123456) can0 1A0#0011223344`,
and optionally --baseline FILE, a log of the same vehicle in a known good
state.

Checks:
  unknown-identifier (high)   an identifier the baseline does not have
  sent-too-often (high)       an identifier arrives at least twice as often as
                              in the baseline, the usual trace of injected
                              messages
  length-changed (medium)     another payload length than in the baseline
  diagnostic-security-request (high)  a diagnostic request (UDS) that unlocks,
                              writes, resets, starts a routine or loads code
  diagnostic-request (low)    other diagnostic requests; normal in a workshop

Without a baseline only the diagnostic checks run, and the report says so.
Identifiers seen fewer than 10 times are not judged by their timing. Payload
checksums and counters are maker specific and not read.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, read_text, run  # noqa: E402

SCHEMA = "secai.can-log-triage/1"
LINE = re.compile(r"^\((\d+\.\d+)\)\s+(\S+)\s+([0-9A-Fa-f]{3,8})##?([0-9A-Fa-f]*|R\d?)")
UDS = {0x10: "session control", 0x11: "reset", 0x14: "clear fault memory", 0x19: "read fault memory", 0x22: "read data", 0x23: "read memory",
       0x27: "security access", 0x28: "communication control", 0x2E: "write data", 0x2F: "input and output control", 0x31: "routine control",
       0x34: "request download", 0x36: "transfer data", 0x3D: "write memory", 0x3E: "keep session", 0x85: "fault setting"}
STRONG = {0x11, 0x27, 0x28, 0x2E, 0x2F, 0x31, 0x34, 0x36, 0x3D}
MIN_FRAMES = 10


def load(path: str) -> tuple[dict, int, int]:
    """{(bus, id): [(time, payload)]}, frames, unreadable lines."""
    out, frames, bad = defaultdict(list), 0, 0
    for ln in read_text(path).splitlines():
        m = LINE.match(ln.strip())
        if m:
            out[(m.group(2), m.group(3).upper())].append((float(m.group(1)), m.group(4)))
            frames += 1
        elif ln.strip():
            bad += 1
    if not frames:
        raise InputError(f"no CAN frames in {path} (candump log format expected)")
    return out, frames, bad


def _period(rows: list) -> "float | None":
    """Median distance between frames."""
    if len(rows) < MIN_FRAMES:
        return None
    t = sorted(r[0] for r in rows)
    gaps = sorted(b - a for a, b in zip(t, t[1:]))
    return gaps[len(gaps) // 2]


def _is_request(cid: str) -> bool:
    n = int(cid, 16)
    return n == 0x7DF or 0x7E0 <= n <= 0x7E7 or (len(cid) == 8 and (n >> 16) in (0x18DA, 0x18DB) and n & 0xFF in range(0xF0, 0x100))


def collect(args):
    log, frames, bad = load(args.log)
    out, notes = [], []
    if args.baseline:
        base, _, _ = load(args.baseline)
        for (bus, cid), rows in sorted(log.items()):
            old = base.get((bus, cid)) or next((v for (b, c), v in base.items() if c == cid), None)
            if old is None:
                if not _is_request(cid):
                    out.append(finding("unknown-identifier", "high", f"{bus} {cid}: {len(rows)} frame(s), not in the baseline", id=cid))
                continue
            p, q = _period(old), _period(rows)
            if p and q and q > 0 and p / q >= 2:
                out.append(finding("sent-too-often", "high", f"{bus} {cid}: every {q * 1000:.0f} ms, {p * 1000:.0f} ms in the baseline", id=cid))
            lens = {len(d) // 2 for _, d in rows} - {len(d) // 2 for _, d in old}
            if lens:
                out.append(finding("length-changed", "medium", f"{bus} {cid}: payload of {', '.join(map(str, sorted(lens)))} byte(s)", id=cid))
    else:
        notes.append("no baseline: unknown identifiers, timing and lengths were not judged")
    seen: Counter = Counter()
    for (bus, cid), rows in log.items():
        if _is_request(cid):
            for _, d in rows:
                b = bytes.fromhex(d) if len(d) % 2 == 0 and not d.startswith("R") else b""
                sid = b[1] if len(b) > 1 and b[0] >> 4 == 0 else b[2] if len(b) > 2 and b[0] >> 4 == 1 else None
                if sid in UDS:
                    seen[(bus, cid, sid)] += 1
    for (bus, cid, sid), n in sorted(seen.items()):
        strong = sid in STRONG
        out.append(finding("diagnostic-security-request" if strong else "diagnostic-request", "high" if strong else "low",
                           f"{bus} {cid}: {UDS[sid]} (service {sid:#04x}), {n} time(s)", id=cid))
    if bad:
        notes.append(f"{bad} line(s) are not CAN frames and were not read")
    return out, {"frames": frames, "identifiers": len(log), "unreadable": bad}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--log", required=True, help="candump log file")
        ap.add_argument("--baseline", help="log of the same vehicle in a known good state")
    return run(argv, doc="Offline triage of vehicle network logs.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
