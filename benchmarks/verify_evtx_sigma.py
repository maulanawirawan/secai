"""Repeats the measurements in docs/VERIFICATION.md.

Needs a checkout of the public Sigma rule collection, which publishes real
event logs next to many of its rules (folder `regression_data`):

  git clone --depth 1 https://github.com/SigmaHQ/sigma
  python benchmarks/verify_evtx_sigma.py --sigma sigma
  python benchmarks/verify_evtx_sigma.py --sigma sigma --windows   # on Windows

1. Hunt: every rule with an own sample log must hit that log.
2. Convert: how many rules become a query, per language, and why not.
3. --windows: every event is compared with the XML that `wevtutil` renders.
Nothing is written and nothing is sent anywhere.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import _evtx  # noqa: E402
import rule_convert  # noqa: E402
import sigma_hunt  # noqa: E402
from _triage import load_win_events  # noqa: E402

FOLDERS = ("rules", "rules-emerging-threats", "rules-threat-hunting")


def hunt(root: Path, logs: list[Path]) -> bool:
    start = time.time()
    rules = [r for f in FOLDERS if (root / f).is_dir() for r in sigma_hunt.load_rules(str(root / f), "info")[0]]
    events = [e for p in logs for e in load_win_events(p)]
    hits = {f["check"] for f in sigma_hunt.hunt(events, rules)[0]}
    own = {p.stem for p in logs}
    missing = sorted(own - hits)
    print(f"hunt: {len(rules)} rules, {len(events)} events, {time.time() - start:.1f} s")
    print(f"  rules that hit their own sample log: {len(own) - len(missing)} of {len(own)}")
    for m in missing:
        print(f"  no hit: {m}")
    return not missing


def convert(root: Path) -> None:
    rules = []
    for p in sorted((root / "rules").rglob("*.yml")):
        rules.append(p.read_text(encoding="utf-8"))
    for target in rule_convert.TARGETS:
        ok, why = 0, Counter()
        for text in rules:
            try:
                rule_convert.convert(rule_convert.parse(text), target)
                ok += 1
            except rule_convert.RuleError as exc:
                why[str(exc)[:80]] += 1
        print(f"convert to {target}: {ok} of {len(rules)} ({100 * ok / len(rules):.1f}%)")
        for reason, n in why.most_common(3):
            print(f"  {n} refused: {reason}")


def _shape(el) -> tuple:
    text = (el.text or "").strip("\r\n") if not len(el) else ""
    return el.tag, tuple(sorted(el.attrib.items())), text, tuple(map(_shape, el))


def windows(logs: list[Path]) -> bool:
    same = different = refused = 0
    for p in logs:
        try:
            r = subprocess.run(["wevtutil", "qe", str(p), "/lf:true", "/f:xml", "/uni:true"], capture_output=True)
        except OSError:
            refused += 1  # for example an antivirus reaction to the file name
            continue
        text = re.sub(r"<\?xml[^>]*\?>", "", r.stdout.decode("utf-16", "replace").lstrip("\ufeff"))
        want = [_shape(e) for e in ET.fromstring(f"<E>{text}</E>")]
        got = [_shape(ET.fromstring(x)) for _, x in _evtx.records(p.read_bytes())]
        same += sum(a == b for a, b in zip(want, got))
        different += sum(a != b for a, b in zip(want, got)) + abs(len(want) - len(got))
    print(f"windows: {same} events identical, {different} different, {refused} log(s) Windows did not open")
    return not different


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description="Repeat the measurements in docs/VERIFICATION.md.")
    ap.add_argument("--sigma", type=Path, required=True, help="checkout of the public Sigma rule collection")
    ap.add_argument("--windows", action="store_true", help="also compare with wevtutil (Windows only)")
    args = ap.parse_args(argv)
    logs = sorted((args.sigma / "regression_data").rglob("*.evtx"))
    if not logs:
        print(f"error: no sample logs below {args.sigma / 'regression_data'}", file=sys.stderr)
        return 2
    good = hunt(args.sigma, logs)
    convert(args.sigma)
    if args.windows:
        good = windows(logs) and good
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
