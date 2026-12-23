"""[SAFETY: read-only, ZERO network] broken_link_scan — inventory of
external references in page content + dangling-reference markers (broken
link hijacking).

Input -> mechanism -> output:
  - Input : --file/--dir artifacts (text; binary/oversize skipped AND RECORDED),
            --base-domain (target domain; references to this domain and
            its subdomains count as internal, not external),
            --resolutions (optional).
  - Mechanism: reference extraction — HTML attributes (src/href/action/
            poster/data/srcset/cite/formaction) via html.parser + URL
            http(s) and protocol-relative "//host" in JS/CSS/text via
            regex (including CSS url(...)); dedup per (file, line, url);
            clearly-non-public hosts SKIPPED AND RECORDED (IP literal,
            localhost, TLD reserved RFC 2606/6761: test/example/invalid/
            localhost, internal conventions local/internal, single-label).
            Liveness is JUDGED ONLY from --resolutions:
              * rcode 3 / "nxdomain" -> HIGH external-ref-unregistered
                (LEAD L1 unconfirmed — the only confirmation is registering
                that domain, which this tool NEVER does);
              * rcode 0 + CNAME with a service marker -> INFO
                external-ref-dangling-note (hygiene; a takeover claim =
                territory of takeover-cname-hygiene/fingerprint-checker);
              * rcode 0 without a marker -> not a finding;
              * SERVFAIL/other rcode/no data -> INFO
                external-ref-unresolved (honest: SERVFAIL is NOT proof
                the domain is dead);
              * reference via http:// (not https) -> LOW
                external-script-cleartext (content can be injected by MITM).
  - Output: single-entry JSON {schema, stats, findings} (every finding
            here is at most L1 LEAD unconfirmed), optional --out file (wraps
            the findings.json contract), --fail-on none|any|high|medium|low
            (default none = report only). Exit 0 clean/report, 1 there are
            findings >= the --fail-on threshold, 2 input error fail-closed (file
            missing, zero artifacts parsed, broken resolutions,
            invalid base-domain, >500 files).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "cyphron.broken-link-scan/1"
TOOL = "broken-link-scan"
MAX_FILE_BYTES = 4 * 1024 * 1024        # 4 MB per artifact — larger ones skipped and recorded
MAX_FILES = 500                         # more -> input error fail-closed
MAX_FINDINGS = 5000
MAX_EVIDENCE_PER_HOST = 50

# Reserved TLDs (RFC 2606 / 6761) + internal conventions — hosts below these
# CANNOT be registered by anyone, so they are not broken-link surface.
RESERVED_TLDS = frozenset({
    "test", "example", "invalid", "localhost", "local", "internal",
})
DANGLING_MARKERS = (
    # hosting-service markers commonly used in CNAMEs — LOW CONFIDENCE:
    # a marker is not proof of dangling (live distributions use them too)
    "azurewebsites.net", "azureedge.net", "blob.core.windows.net",
    "cloudfront.net", "github.io", "herokuapp.com", "web.app",
    "firebaseapp.com", "s3.amazonaws.com", "storage.googleapis.com",
    "netlify.app", "vercel.app", "pages.dev", "ghost.io", "pantheon.io",
    "readme.io", "fastly.net",
)
_ATTR_URLS = ("src", "href", "action", "poster", "data", "cite", "formaction")
_RE_URL = re.compile(
    r"""(?:https?:)?//[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?(?::\d{2,5})?(?:[/?#][^\s"'`<>()\\]*)?""")  # noqa: E501
_RE_CSS_URL = re.compile(
    r"url\(\s*['\"]?((?:https?:)?//[^'\")\s]+)['\"]?\s*\)", re.I)
_IP4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_IPV6_RE = re.compile(r"^[0-9a-f:]+:[0-9a-f:.]+$", re.I)

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


class _HtmlRefs(HTMLParser):
    """Collect URLs from HTML attributes + the line they appear on."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hits: list[tuple[str, int]] = []  # (url, line)

    def handle_starttag(self, tag: str,
                        attrs: list[tuple[str, str | None]]) -> None:
        line = self.getpos()[0]
        for k, v in attrs:
            if k.lower() in _ATTR_URLS and v and v.strip():
                val = v.strip()
                if k.lower() == "srcset":  # first candidate only (recorded)
                    val = val.split(",")[0].strip().split(" ")[0]
                self.hits.append((val, line))


def _split_host(raw: str) -> str | None:
    """URL/authority -> lowercase hostname without port; None when not a valid
    network URL."""
    s = raw.strip()
    if s.startswith("//"):
        s = "http:" + s
    try:
        parts = urlsplit(s)
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    return host or None


def _host_class(host: str) -> str | None:
    """None = public host to assess; string = reason skipped (recorded)."""
    if _IP4_RE.match(host) or _IPV6_RE.match(host):
        return "ip-literal"
    labels = host.split(".")
    if host == "localhost" or len(labels) == 1:
        return "single-label"
    if labels[-1].lower() in RESERVED_TLDS:
        return "reserved-tld"
    return None


def _norm_resolution(val) -> dict:
    """Normalise ONE resolution value (string/bool/number/DoH object/map)
    -> {"rcode": int|None, "cname": str, "note": str?}."""
    if isinstance(val, str):
        v = val.strip().lower()
        if v in ("nxdomain", "nx", "rcode3", "status3"):
            return {"rcode": 3}
        if v in ("ok", "resolved", "status0"):
            return {"rcode": 0}
        return {"rcode": None, "note": "unrecognised resolution text"}
    if isinstance(val, bool):
        return {"rcode": 3 if val is False else 0,
                "note": "boolean (false=NXDOMAIN)"}
    if isinstance(val, (int, float)):
        return {"rcode": int(val)}
    if isinstance(val, dict):
        entry: dict = {}
        rcode = val.get("Status", val.get("status"))
        if isinstance(rcode, int) and not isinstance(rcode, bool):
            entry["rcode"] = rcode
        cname_parts = []
        for ans in val.get("Answer") or []:
            if isinstance(ans, dict) and ans.get("data"):
                cname_parts.append(str(ans["data"]).lower())
        if val.get("cname"):
            cname_parts.append(str(val["cname"]).lower())
        entry["cname"] = " ".join(cname_parts)
        return entry
    return {"rcode": None, "note": "unrecognised resolution value type"}


def _load_resolutions(path: str | None) -> dict[str, dict]:
    """Load the resolutions JSON (shape validation) — normalisation is done in
    scan() so the module API and the CLI behave identically."""
    if not path:
        return {}
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("resolutions must be an object {host: value}")
    return {str(h).lower().rstrip("."): v for h, v in raw.items()}


def _classify_resolution(host: str, res: dict | None) -> tuple[str, str, str]:
    """-> (class, severity, state description)."""
    if res is None:
        return ("external-ref-unresolved", "info", "no resolution data")
    rcode = res.get("rcode")
    if rcode == 3:
        return ("external-ref-unregistered", "high",
                "resolver reported NXDOMAIN (rcode 3)")
    if rcode == 0:
        cname = str(res.get("cname") or "")
        if any(m in cname for m in DANGLING_MARKERS):
            return ("external-ref-dangling-note", "info",
                    "CNAME with service marker (%s) — hygiene note, not a "
                    "dangling/takeover claim" % cname[:80])
        return ("external-ref-resolved", "info", "resolver OK (rcode 0)")
    return ("external-ref-unresolved", "info",
            "inconclusive resolution (rcode %s) — SERVFAIL is NOT proof "
            "the domain is dead" % (rcode if rcode is not None else "?"))


def _mk_finding(cls: str, host: str, ev: list, res: dict | None,
                state: str) -> dict:
    """One finding for (class, host). Evidence = first reference."""
    first_file, first_line, first_url = ev[0]
    where = "%s:%d" % (Path(first_file).name, first_line)
    if cls == "external-ref-unregistered":
        title = "External reference to unregistered domain: %s" % host
        desc = ("The page references %s (%d references; e.g. %s) and the "
                "operator's resolution = %s — anyone can register the domain "
                "and so control content the page executes/renders. "
                "LEAD: the only confirmation = registering the domain "
                "(never done by this tool)."
                % (host, len(ev), where, state))
        rec = ("Monitor domain registration; remove/replace the reference; "
               "consider defensive registration.")
        cwe: str | None = "CWE-350"
        extra = {"ref_count": len(ev), "resolution": {
            "rcode": (res or {}).get("rcode"),
            "cname": ((res or {}).get("cname") or "")[:200]}}
    elif cls == "external-script-cleartext":
        title = "External reference via http:// (cleartext): %s" % host
        desc = ("Third-party content loaded via http:// (%d references; "
                "e.g. %s) — can be swapped by anyone positioned as MITM, "
                "same end effect as a dead-domain reference."
                % (len(ev), where))
        rec = "Use https:// (or remove it if unused)."
        cwe = "CWE-311"
        extra = {"ref_count": len(ev)}
    elif cls == "external-ref-dangling-note":
        title = "Service-marker CNAME on external reference: %s" % host
        desc = ("External reference %s; resolution OK with a CNAME "
                "carrying a hosting-service marker (%s). Hygiene note — "
                "dangling/fingerprint = territory of takeover-cname-hygiene + "
                "takeover-fingerprint-checker."
                % (host, ((res or {}).get("cname") or "")[:120]))
        rec = "Check the service ownership claim if this host is critical."
        cwe = None
        extra = {"ref_count": len(ev), "resolution": {
            "rcode": 0, "cname": ((res or {}).get("cname") or "")[:200]}}
    else:  # external-ref-unresolved
        title = "External reference without resolution: %s" % host
        desc = ("External reference %s (%d; e.g. %s) has no resolver "
                "answer in --resolutions (%s) — liveness cannot be judged: "
                "not considered safe, not considered dead."
                % (host, len(ev), where, state))
        rec = "Include the resolver answer for this host in --resolutions."
        cwe = None
        extra = {"ref_count": len(ev)}

    f = make_finding(
        tool=TOOL, title=title,
        severity={"external-ref-unregistered": "high",
                  "external-script-cleartext": "low",
                  "external-ref-dangling-note": "info",
                  "external-ref-unresolved": "info"}[cls],
        description=desc, recommendation=rec, cwe=cwe,
        target_url=first_url, file_path=first_file, line_start=first_line,
        evidence_kind="dns" if cls == "external-ref-unregistered"
        else "content",
        confidence=1.0 if cls == "external-ref-unregistered" else 0.9,
        status="unconfirmed", extra=extra,
    )
    if cls == "external-ref-unregistered":
        f["response"] = json.dumps(res or {}, sort_keys=True)[:400]
    return f


def scan(artifacts: list[tuple[str, str]], base_domain: str | None,
         resolutions: dict) -> dict:
    """artifacts = [(file_name, text_content)]. Deterministic, zero network.
    resolutions: raw map {host: "nxdomain"|rcode|DoH object} — normalised
    here so the CLI and module callers are identical."""
    base = (base_domain or "").lower().rstrip(".")
    if base and _host_class(base):
        raise ValueError("base-domain is not a public host: %r" % base_domain)
    resolutions = {str(h).lower().rstrip("."): _norm_resolution(v)
                   for h, v in (resolutions or {}).items()}
    refs: dict[str, dict] = {}   # host -> {"evidence": [(file, line, url)]}
    skipped_hosts: dict[str, str] = {}
    internal_refs = 0
    notes: list[str] = []
    for fname, text in artifacts:
        if "\x00" in text[:8192]:
            notes.append("binary skipped: %s" % fname)
            continue
        if len(text.encode("utf-8", errors="replace")) > MAX_FILE_BYTES:
            notes.append("exceeds %d bytes, skipped: %s"
                         % (MAX_FILE_BYTES, fname))
            continue
        pairs: list[tuple[str, int]] = []
        if fname.lower().endswith((".html", ".htm", ".svg", ".xhtml")):
            try:
                p = _HtmlRefs()
                p.feed(text)
                p.close()
                pairs.extend(p.hits)
            except Exception as exc:  # corrupt parser → honest, continue with regex
                notes.append("html parse failed %s: %s" % (fname, exc))
        for m in _RE_URL.finditer(text):          # JS string / plain text
            pairs.append((m.group(0), text.count("\n", 0, m.start()) + 1))
        for m in _RE_CSS_URL.finditer(text):      # CSS url(...)
            pairs.append((m.group(1), text.count("\n", 0, m.start()) + 1))
        seen: set[tuple[str, int]] = set()
        for raw, line in pairs:
            key = (raw[:200], line)
            if key in seen:
                continue
            seen.add(key)
            host = _split_host(raw)
            if not host:
                continue
            if base and (host == base or host.endswith("." + base)):
                internal_refs += 1
                continue
            cls = _host_class(host)
            if cls:
                skipped_hosts.setdefault(host, cls)
                continue
            ev = refs.setdefault(host, {"evidence": []})
            if len(ev["evidence"]) < MAX_EVIDENCE_PER_HOST:
                ev["evidence"].append((fname, line, raw[:200]))

    findings = []
    for host in sorted(refs):
        ev = refs[host]["evidence"]
        first_file, first_line, first_url = ev[0]
        res = resolutions.get(host)
        cls, sev, state = _classify_resolution(host, res)
        scheme_http = first_url.lower().startswith("http://")

        # cleartext (http://) fact = SEPARATE finding, does not override
        # the liveness classification — unless the host is already unregistered (high
        # dominates; cleartext on a dead domain is redundant).
        if scheme_http and cls != "external-ref-unregistered":
            findings.append(_mk_finding(
                "external-script-cleartext", host, ev, None, state))

        if cls == "external-ref-resolved":
            continue  # OK via https (or its cleartext was already recorded)

        findings.append(_mk_finding(cls, host, ev, res, state))
        if len(findings) >= MAX_FINDINGS:
            notes.append("reached MAX_FINDINGS, the rest was not assessed")
            break

    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]],
                                 f["file_path"] or "", f["line_start"] or 0,
                                 f["target_url"] or ""))
    stats = {
        "artifacts": len(artifacts),
        "external_hosts": len(refs),
        "internal_refs": internal_refs,
        "skipped_hosts": len(skipped_hosts),
        "findings": len(findings),
        "by_severity": {},
    }
    for f in findings:
        stats["by_severity"][f["severity"]] = \
            stats["by_severity"].get(f["severity"], 0) + 1
    return {
        "schema": SCHEMA,
        "tool": TOOL,
        "stats": stats,
        "skipped_hosts": dict(sorted(skipped_hosts.items())),
        "notes": notes,
        "findings": findings,
    }


def _collect(paths: list[str], dirs: list[str]) -> list[tuple[str, str]]:
    files: list[Path] = []
    for p in paths:
        fp = Path(p)
        if not fp.is_file():
            raise ValueError("file not found: %s" % fp)
        files.append(fp)
    for d in dirs:
        dp = Path(d)
        if not dp.is_dir():
            raise ValueError("directory does not exist: %s" % dp)
        got = sorted(x for x in dp.rglob("*")
                     if x.is_file() and x.stat().st_size <= MAX_FILE_BYTES)
        files.extend(got)
    if len(files) > MAX_FILES:
        raise ValueError("too many files (%d > %d)"
                         % (len(files), MAX_FILES))
    if not files:
        raise ValueError("zero input artifacts")
    return [(str(fp), fp.read_text(encoding="utf-8", errors="replace"))
            for fp in files]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Inventory of external references in page content + "
                    "broken link hijacking markers — offline, zero network, "
                    "fail-closed.")
    ap.add_argument("--file", action="append", default=[],
                    help="page artifact (HTML/JS/CSS/text), repeatable")
    ap.add_argument("--dir", action="append", default=[],
                    help="crawl artifact directory, repeatable")
    ap.add_argument("--base-domain",
                    help="target domain; references here = internal")
    ap.add_argument("--resolutions",
                    help="JSON map of resolver answers "
                         "{host: nxdomain|rcode|DoH object}")
    ap.add_argument("--out", help="write the findings.json contract to a file")
    ap.add_argument("--fail-on", default="none",
                    choices=["none", "any", "high", "medium", "low"],
                    help="exit-1 threshold (default none = report only)")
    args = ap.parse_args(argv)
    if not args.file and not args.dir:
        print("[broken-link-scan] input error: --file/--dir required",
              file=sys.stderr)
        return 2
    try:
        artifacts = _collect(args.file, args.dir)
        resolutions = _load_resolutions(args.resolutions)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("[broken-link-scan] input error: %s" % exc, file=sys.stderr)
        return 2

    try:
        result = scan(artifacts, args.base_domain, resolutions)
    except ValueError as exc:
        print("[broken-link-scan] scan error: %s" % exc, file=sys.stderr)
        return 2
    result["requests"] = 0
    rendered = json.dumps(result, ensure_ascii=False, indent=2,
                          sort_keys=True)
    if args.out:
        write_findings(args.out, result["findings"], meta={
            "schema": SCHEMA, "tool": TOOL, "stats": result["stats"],
            "skipped_hosts": result["skipped_hosts"],
            "notes": result["notes"], "requests": 0,
        })
    print(rendered)
    if args.fail_on == "none":
        return 0
    if args.fail_on == "any":
        return 1 if result["findings"] else 0
    need = {"high": {"high"}, "medium": {"high", "medium"},
            "low": {"low", "medium", "high"}}[args.fail_on]
    return 1 if any(f["severity"] in need for f in result["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
