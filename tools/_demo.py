"""`secai demo` — ten seconds, one terminal, nothing leaves this computer.

Part 1 starts a small practice site on 127.0.0.1 and runs four of secai's
own checks against it. Part 2 hunts through a synthetic event log with four
own rules. The output is the same on every run, and the picture in the README
is drawn from it (`--svg FILE`).
"""
from __future__ import annotations

import argparse
import html
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in ("tools", "skills", "core"):
    sys.path.insert(0, str(ROOT / _p))
import check_engine  # noqa: E402
import sigma_hunt  # noqa: E402
from _triage import load_win_events  # noqa: E402
from http_probe import Probe  # noqa: E402

CHECKS = ("docker-compose-file", "prometheus-metrics", "prometheus-configuration", "apache-server-status")
PAGES = {
    "/docker-compose.yml": "services:\n  db:\n    image: postgres:16\n",
    "/metrics": "# HELP up Service is up\n# TYPE up gauge\nup 1\n",
}


class _Site(BaseHTTPRequestHandler):
    """Two real exposures, and one path that answers everything the same way."""

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        body = PAGES.get(self.path)
        if self.path.startswith("/api/"):  # a catch-all: looks like a finding, is none
            body = json.dumps({"status": "success", "data": {"yaml": "global: {}"}})
        self.send_response(200 if body else 404)
        self.end_headers()
        self.wfile.write((body or "not found").encode())


def web_part() -> list[tuple[str, str]]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        checks = [c for c in check_engine.load_checks(check_engine.CHECKS) if c["id"] in CHECKS]
        rows, meta = check_engine.audit(base, checks, check_engine.observe(base, checks, Probe(40)))
    finally:
        srv.shutdown()
        srv.server_close()
    by = {r["check"] if "check" in r else r["extra"]["check"]: r for r in rows}
    out = []
    for c in sorted(checks, key=lambda c: CHECKS.index(c["id"])):
        path = c["request"]["path"]
        if c["id"] in meta["matched"]:
            r = by[c["id"]]
            out.append(("proven", f"PROVEN   L{r['verdict']}  {c['severity']:<7} {path:<24} seen twice, random path differs"))
        elif c["id"] in meta["discarded_by_control"]:
            out.append(("dropped", f"DROPPED  --  {'':<7} {path:<24} a random path gives the same answer"))
        else:
            out.append(("clear", f"CLEAR    L0  {'':<7} {path:<24} checked, not there"))
    return out


def log_part() -> tuple[list[tuple[str, str]], int]:
    events = load_win_events(ROOT / "assets" / "demo" / "fake-captcha.evtx")
    rules, _ = sigma_hunt.load_rules(str(ROOT / "assets" / "demo" / "rules"), "low")
    found, _, _ = sigma_hunt.hunt(events, rules)
    found.sort(key=lambda f: f["first"])
    return [("hit", f"{f['first'][11:19]}  {f['severity']:<7} {f['title']}") for f in found], len(events)


def transcript() -> list[tuple[str, str]]:
    """(style, line) of the whole demo."""
    hits, n = log_part()
    return [
        ("cmd", "secai demo"),
        ("", ""),
        ("head", "1. Web checks against a practice site on this computer"),
        *[(s, "   " + t) for s, t in web_part()],
        ("", ""),
        ("head", f"2. Four Sigma rules against a Windows event log ({n} events, .evtx)"),
        *[(s, "   " + t) for s, t in hits],
        ("", ""),
        ("note", "Every line above carries its evidence. No proof, no report."),
    ]


NEXT = """
Next steps
  secai check --url https://your-host          63 own checks, each with a control
  secai hunt --log Security.evtx --rules DIR   your Sigma rules, no other software
  secai list                                   everything else
Use them only on systems you own or are allowed to test.
"""

COLOURS = {"cmd": "#eef0f3", "head": "#b388ff", "proven": "#c6ff4a", "dropped": "#8b909a", "clear": "#8b909a", "hit": "#ffb454",
           "note": "#eef0f3", "": "#eef0f3"}


def svg(lines: list[tuple[str, str]]) -> str:
    """Terminal picture that prints its lines one after another."""
    step, top, left = 24, 74, 28
    width, height = 860, top + step * len(lines) + 18
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" '
           'aria-label="Output of the command secai demo">',
           "<style>text{font:14px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre}"
           "@media (prefers-reduced-motion:no-preference){.l{opacity:0;animation:s .01s linear forwards}@keyframes s{to{opacity:1}}}</style>",
           f'<rect width="{width}" height="{height}" rx="10" fill="#0c0e12"/>',
           '<circle cx="28" cy="26" r="6" fill="#ff5f57"/><circle cx="48" cy="26" r="6" fill="#febc2e"/><circle cx="68" cy="26" r="6" fill="#28c840"/>']
    delay = 0.2
    for i, (style, line) in enumerate(lines):
        if line:
            text = ("$ " if style == "cmd" else "") + line
            weight = ' font-weight="bold"' if style in ("head", "cmd") else ""
            out.append(f'<text class="l" style="animation-delay:{delay:.1f}s" x="{left}" y="{top + step * i}" fill="{COLOURS[style]}"{weight} '
                       f'xml:space="preserve">{html.escape(text)}</text>')
            delay += 0.9 if style in ("cmd", "head") else 0.35
    return "\n".join([*out, "</svg>"]) + "\n"


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(prog="secai demo", description="Ten-second tour on this computer only; sends nothing out.")
    ap.add_argument("--svg", type=Path, help="write the demo as an animated picture")
    args = ap.parse_args(argv)
    lines = transcript()
    if args.svg:
        args.svg.write_text(svg(lines), encoding="utf-8", newline="\n")
        print(f"wrote {args.svg}")
        return 0
    for _style, line in lines[2:]:
        print(line)
    print(NEXT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
