"""[SAFETY: read-only] deser_blob_triage — finds serialized objects in
captured requests, cookies, logs and files. OFFLINE; nothing is ever
deserialized.

Niche vs existing code: taint_engine finds the dangerous call in source code,
model_file_scan reads model files. This tool finds the other end: the place
where a client hands an object to the server.

Input: --capture FILE (text, HAR, raw request; repeatable). Values are tried as
they are, URL-decoded, base64, hex, and gzip inside base64.

Recognised: Java streams, PHP serialize, .NET BinaryFormatter and
LosFormatter view state, Ruby Marshal, Python pickle, Node.js function markers,
and type names inside JSON or YAML ("$type", "@type", !!java, !ruby/object).

Checks:
  serialized-object (high)        the client holds an object the server reads
                                  back; test on your own system whether a
                                  changed one is refused
  serialized-gadget-class (critical)  the object names a class known from
                                  attack chains: in traffic, that is an attack
  type-chosen-by-input (medium)   the input names the class to create

View state is normal in older .NET pages and safe while its signature check
is on, so it is only medium. A clean result covers these formats only.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import base64
import binascii
import pickletools
import re
import sys
import urllib.parse
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, read_bytes, run  # noqa: E402

SCHEMA = "secai.deser-blob-triage/1"
MAX_VALUE = 2_000_000
GADGETS = re.compile(
    r"AnnotationInvocationHandler|BadAttributeValueExpException|TemplatesImpl|commons\.collections4?\.(functors|keyvalue|map)|"
    r"commons\.beanutils\.BeanComparator|InvokerTransformer|JdbcRowSetImpl|java\.rmi\.server\.(UnicastRemoteObject|RemoteObjectInvocationHandler)|"
    r"ObjectDataProvider|WindowsIdentity|TextFormattingRunProperties|TypeConfuseDelegate|PSObject|ActivitySurrogateSelector|"
    r"Gem::(Requirement|Installer|SpecFetcher)|Monolog\\|GuzzleHttp\\Psr7\\FnStream|PendingBroadcast|Swift_KeyCache", re.I)
TYPE_HINT = re.compile(r"[\"'](\$type|@type|@class|__type|java_class|_class)[\"']\s*:\s*[\"']([\w.$+\\`]+(?:\.[\w.$+`]+)+)[^\"']*[\"']|(!!(?:java|javax|com|org)[\w./]+|!ruby/(?:object|hash|struct):?[\w:]*|"
                       r"!!python/(?:object|name|module)[\w/.:]*)")
PHP = re.compile(rb'(?:^|[;{}])[OC]:\d{1,4}:"([\\\w]+)":\d+:\{|^a:\d+:\{(?:[isdb]:|a:)')


def _java_classes(b: bytes) -> list[str]:
    out = []
    for m in re.finditer(rb"[rq]\x00([\x03-\xff])", b):
        name = b[m.end():m.end() + m.group(1)[0]]
        if re.fullmatch(rb"[\w.$\[;/]+", name) and b"." in name:
            out.append(name.decode())
    return out


def _is_pickle(b: bytes) -> bool:
    if not (b[:1] == b"\x80" and len(b) > 12 and 2 <= b[1] <= 5 and b.rstrip(b"\n")[-1:] == b"."):
        return False
    try:
        return sum(1 for _ in pickletools.genops(b)) > 3
    except Exception:  # noqa: BLE001 - any parser error means "not a pickle"
        return False


def identify(b: bytes) -> "tuple[str, list[str]] | None":
    """(format, class names) of raw bytes."""
    if b[:4] == b"\xac\xed\x00\x05":
        return "Java", _java_classes(b)
    if b[:17] == b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00" or b[:9] == b"\x00\x01\x00\x00\x00\xff\xff\xff\xff":
        return ".NET BinaryFormatter", sorted({x.decode() for x in re.findall(rb"System(?:\.\w+){1,6}", b)})[:8]
    if b[:2] == b"\xff\x01" and len(b) > 12 and b[2] in (0x05, 0x0C, 0x0D, 0x0F, 0x10, 0x14, 0x15, 0x16, 0x17, 0x18):
        return ".NET view state", []
    m = PHP.search(b[:4000])
    if m:
        return "PHP", sorted({x.decode("latin-1") for x in re.findall(rb'[OC]:\d+:"([\\\w]+)"', b)})
    if b[:2] == b"\x04\x08" and b[2:3] in b"o{[IuU" and len(b) > 6:
        return "Ruby Marshal", sorted({x.decode("latin-1") for x in re.findall(rb"o:.([A-Z][\w:]+)", b)})
    if _is_pickle(b):
        return "Python pickle", []
    if b"_$$ND_FUNC$$_" in b:
        return "Node.js function", []
    return None


def unpack(value: str):
    """Yields the byte forms a value may stand for."""
    v = urllib.parse.unquote(value) if "%" in value else value
    yield v.encode("latin-1", "replace")
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){8,}", v):
        yield bytes.fromhex(v)
    t = v.replace("-", "+").replace("_", "/").rstrip("=")
    if len(t) >= 12 and re.fullmatch(r"[A-Za-z0-9+/]+", t):
        try:
            raw = base64.b64decode(t[:len(t) - (len(t) % 4 == 1)] + "=" * (-(len(t) - (len(t) % 4 == 1)) % 4))
        except (binascii.Error, ValueError):
            return
        yield raw
        if raw[:2] == b"\x1f\x8b":
            try:
                yield zlib.decompressobj(31).decompress(raw, MAX_VALUE)
            except zlib.error:
                pass


def scan(data: bytes, name: str) -> list[dict]:
    out, seen = [], set()

    def report(kind: str, classes: list[str], shown: str):
        bad = next((c for c in classes if GADGETS.search(c)), None)
        key = (kind, tuple(classes))
        if key in seen:
            return
        seen.add(key)
        what = f"{name}: {kind} object" + (f" ({', '.join(classes[:4])})" if classes else "") + f", starts with {shown[:24]!r}"
        if bad:
            out.append(finding("serialized-gadget-class", "critical", f"{what}; {bad} is known from attack chains", format=kind))
        else:
            out.append(finding("serialized-object", "medium" if "view state" in kind else "high", what, format=kind))
    whole = identify(data)
    if whole:
        report(*whole, data[:12].hex())
        return out
    text = data.decode("latin-1")
    values = re.findall(r"[A-Za-z0-9+/_%-]{12,}={0,2}", text) + re.findall(r"[OCa]:\d+:[^\s'<>]{4,4000}", text)
    for v in dict.fromkeys(x[:MAX_VALUE] for x in values):
        for raw in unpack(v):
            hit = identify(raw)
            if hit:
                report(*hit, v)
                break
    if "_$$ND_FUNC$$_" in text and not any(f.get("format") == "Node.js function" for f in out):
        report("Node.js function", [], "_$$ND_FUNC$$_")
    for m in TYPE_HINT.finditer(text):
        cls = m.group(2) or m.group(3)
        if ("t", cls) not in seen:
            seen.add(("t", cls))
            out.append(finding("type-chosen-by-input", "medium", f"{name}: the input names the type {cls}" + (
                ", known from attack chains" if GADGETS.search(cls) else "")))
    return out


def collect(args):
    out = []
    for p in args.capture:
        data = read_bytes(p)
        if not data.strip():
            raise InputError(f"file is empty: {p}")
        out += scan(data, Path(p).name)
    return out, {"files": len(args.capture)}, []


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--capture", action="append", required=True, help="captured traffic, log or file (repeatable)")
    return run(argv, doc="Find serialized objects in captured data, without deserializing them.", schema=SCHEMA, configure=configure,
               collect=collect)


if __name__ == "__main__":
    sys.exit(main())
