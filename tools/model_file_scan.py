"""[SAFETY: read-only] model_file_scan — finds code that would run when an AI
model file is loaded, and writes an AI bill of materials. NO network, and
nothing is ever loaded, unpickled or rendered: files are only parsed.

Niche vs existing code: skill_vet and mcp_tool_vet judge agent extensions.
Nothing looked into model files.

Input: --path FILE|DIR (repeatable). Understood: pickle and everything that
wraps it (.pkl .pt .pth .ckpt .bin .joblib .npy .npz), safetensors, GGUF,
Keras (.keras, .h5), ONNX, config.json, tokenizer_config.json, *.jinja.

Checks:
  pickle-code-execution (critical)   a pickle calls something that runs code,
                                     starts a process or opens a connection
  pickle-unknown-callable (medium)   a pickle calls a function from a package
                                     that is not a known model library
  keras-lambda-layer (high)          the layer contains Python code
  template-code-execution (critical) a chat template reaches Python internals
  repository-code-required (medium)  auto_map: loading runs Python files from
                                     the model repository
  archive-path-traversal (high), external-data-path (high)
  broken-header (medium)             sizes or offsets that do not fit the file

A pickle can hide what it calls. The scan reports the imports it finds, so a
clean pickle is "nothing found", not "safe": prefer safetensors.

Exit: 0 nothing at or above --fail-on (default high); 1 findings; 2 input error.
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import pickletools
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _triage import InputError, finding, run  # noqa: E402

SCHEMA = "secai.model-file-scan/1"
PICKLE_EXT = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".sav", ".npy", ".npz"}
OTHER_EXT = {".safetensors", ".gguf", ".keras", ".h5", ".hdf5", ".onnx", ".jinja"}
CONFIGS = {"config.json", "tokenizer_config.json", "chat_template.json"}
CAP = 256 * 1024 * 1024
DANGER = re.compile(
    r"^(os|posix|nt|ntpath|posixpath|subprocess|_posixsubprocess|sys|runpy|importlib|imp|shutil|socket|_socket|ssl|pty|commands|ctypes|_ctypes|"
    r"webbrowser|urllib|urllib3|http|requests|httpx|aiohttp|ftplib|smtplib|telnetlib|xmlrpc|code|codeop|pdb|bdb|timeit|cProfile|profile|"
    r"trace|pip|setuptools|distutils|marshal|types|pickle|_pickle|dill|cloudpickle|shelve|asyncio|multiprocessing|threading|signal|"
    r"platform|tempfile|pathlib|glob|fileinput|io|_io|idlelib|lib2to3|venv|ensurepip|zipimport|pkgutil|site|gc|inspect|"
    r"numpy\.testing.*|torch\.hub|torch\.utils\.cpp_extension|torch\.serialization|torch\._inductor.*|torch\.fx.*|tensorflow\.python\.\w*\.?load.*)"
    r"(\.|$)")
DANGER_BUILTIN = {"eval", "exec", "compile", "execfile", "__import__", "getattr", "setattr", "delattr", "open", "input", "breakpoint",
                  "globals", "locals", "vars", "apply", "map", "filter"}
DANGER_NAMES = {("operator", "attrgetter"), ("operator", "methodcaller"), ("operator", "itemgetter"), ("_operator", "attrgetter"),
                ("_operator", "methodcaller"), ("functools", "partial"), ("functools", "reduce"), ("torch", "load"), ("numpy", "load"),
                ("numpy", "fromfile"), ("pandas", "read_pickle"), ("pandas", "eval"), ("joblib", "load")}
SAFE = re.compile(
    r"^(collections|datetime|decimal|fractions|uuid|enum|copyreg|copy_reg|_codecs|array|torch|numpy|scipy|pandas|sklearn|xgboost|lightgbm|"
    r"catboost|transformers|tokenizers|sentence_transformers|safetensors|tensorflow|keras|jax|jaxlib|flax|joblib|pytorch_lightning|lightning|"
    r"lightning_fabric|omegaconf|gensim|spacy|statsmodels|argparse|logging|functools|operator|_operator|typing|dataclasses|re|math|random)(\.|$)")
SAFE_BUILTIN = {"set", "frozenset", "dict", "list", "tuple", "int", "float", "bool", "str", "bytes", "bytearray", "complex", "slice", "range",
                "object", "type", "print", "long", "unicode", "NotImplementedType", "ellipsis"}
TEMPLATE = re.compile(r"__\w+__|\b(cycler|joiner|lipsum)\b|\bpopen\s*\(|\|\s*attr\b|\b_module\b|\bsubprocess\b")
LAMBDA = re.compile(rb'"class_name"\s*:\s*"Lambda"')
LOCATION = re.compile(rb"\x0a\x08location\x12([\x01-\xff])([ -~]{1,255})")


def pickle_calls(fh) -> tuple[list[tuple[str, str]], int]:
    """Imports named in a stream of pickles, and the number of opcodes read.
    Reading stops at the first error, as unpickling would; earlier code has
    run by then, so what was found before still counts."""
    calls, total = [], 0
    while True:
        strings: list[str] = []
        memo: dict = {}
        count = 0
        try:
            for op, arg, _pos in pickletools.genops(fh):
                count += 1
                name = op.name
                if name in ("GLOBAL", "INST"):
                    mod, _, attr = str(arg).partition(" ")
                    calls.append((mod, attr))
                    strings.append("")
                elif name == "STACK_GLOBAL":
                    calls.append((strings[-2], strings[-1]) if len(strings) > 1 else ("?", "?"))
                    strings.append("")
                elif isinstance(arg, str) and ("UNICODE" in name or "STRING" in name):
                    strings.append(arg)
                elif name == "MEMOIZE":
                    memo[len(memo)] = strings[-1] if strings else ""
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[arg] = strings[-1] if strings else ""
                elif name in ("GET", "BINGET", "LONG_BINGET"):
                    strings.append(memo.get(arg, ""))
                if len(strings) > 200_000:
                    del strings[:-1000]
        except Exception:  # noqa: BLE001 - any parser error simply ends the stream
            return calls, total + count
        total += count
        if count == 0:
            return calls, total


def judge_calls(calls: list[tuple[str, str]], where: str) -> list[dict]:
    bad, unknown = [], []
    for mod, attr in dict.fromkeys(calls):
        builtin = mod in ("builtins", "__builtin__", "__builtins__")
        first = attr.split(".")[0]
        if (builtin and first in DANGER_BUILTIN) or DANGER.match(mod) or (mod, first) in DANGER_NAMES or mod == "?":
            bad.append(f"{mod}.{attr}")
        elif not (builtin and first in SAFE_BUILTIN) and not (SAFE.match(mod) and not builtin):
            unknown.append(f"{mod}.{attr}")
    out = []
    if bad:
        out.append(finding("pickle-code-execution", "critical", f"{where} calls {', '.join(bad[:6])} when it is loaded", file=where))
    if unknown:
        out.append(finding("pickle-unknown-callable", "medium", f"{where} calls code outside the known model libraries: {', '.join(unknown[:6])}",
                           file=where))
    return out


def _unwrap(fh, head: bytes):
    """Compressed pickles (joblib) -> a readable stream."""
    for magic, opener in ((b"\x1f\x8b", gzip.GzipFile), (b"BZh", bz2.BZ2File), (b"\xfd7zXZ", lzma.LZMAFile)):
        if head.startswith(magic):
            return opener(fileobj=fh) if opener is gzip.GzipFile else opener(fh)
    if head[:1] == b"\x78" and head[1:2] in b"\x01\x5e\x9c\xda":
        try:
            return io.BytesIO(zlib.decompressobj().decompress(fh.read(), CAP))
        except zlib.error:
            fh.seek(0)
    return fh


def scan_pickle(fh, where: str) -> tuple[list[dict], bool]:
    """-> (findings, whether it was a pickle at all)."""
    head = fh.read(8)
    fh.seek(0)
    if head[:6] == b"\x93NUMPY":
        data = fh.read(CAP)
        n = struct.unpack_from("<H", data, 8)[0] + 10 if data[6] == 1 else struct.unpack_from("<I", data, 8)[0] + 12
        if b"'O'" not in data[:n] and b"|O" not in data[:n]:
            return [], True
        fh = io.BytesIO(data[n:])
    calls, ops = pickle_calls(_unwrap(fh, head))
    return judge_calls(calls, where), ops > 1


def scan_zip(path: Path, name: str) -> tuple[list[dict], bool]:
    out, any_pickle = [], False
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            n = i.filename.replace("\\", "/")
            if n.startswith("/") or ".." in n.split("/") or re.match(r"[A-Za-z]:", n):
                out.append(finding("archive-path-traversal", "high", f"{name} contains the entry {n!r}", file=name))
                continue
            if i.is_dir() or i.file_size > CAP or i.flag_bits & 1:
                continue
            low = n.lower()
            if low.endswith((".pkl", ".pickle", ".npy")) or low.endswith("/data") or low in ("data", "data.pkl"):
                f, was = scan_pickle(io.BytesIO(z.read(i)), f"{name}!{n}")
                out += f
                any_pickle |= was
            elif low.endswith("config.json"):
                if LAMBDA.search(z.read(i)):
                    out.append(finding("keras-lambda-layer", "high", f"{name} has a Lambda layer, which holds Python code", file=name))
    return out, any_pickle


def gguf_strings(fh, size: int):
    """Yields (key, value) for string metadata; ValueError when the header is broken."""
    def take(n):
        if n < 0 or n > size:
            raise ValueError("length outside the file")
        b = fh.read(n)
        if len(b) != n:
            raise ValueError("header is cut off")
        return b

    def u(fmt):
        return struct.unpack("<" + fmt, take(struct.calcsize(fmt)))[0]
    fixed = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

    def skip(kind, depth=0):
        if kind in fixed:
            take(fixed[kind])
        elif kind == 8:
            take(u("Q"))
        elif kind == 9 and depth < 4:
            sub, n = u("I"), u("Q")
            if n > size:
                raise ValueError("array longer than the file")
            if sub in fixed:
                take(fixed[sub] * n)
            else:
                for _ in range(n):
                    skip(sub, depth + 1)
        else:
            raise ValueError(f"unknown value type {kind}")
    take(4)
    ver = u("I")
    if ver not in (2, 3):
        raise ValueError(f"unsupported version {ver}")
    u("Q")
    n = u("Q")
    if n > 100_000:
        raise ValueError("too many metadata entries")
    for _ in range(n):
        key = take(u("Q")).decode("utf-8", "replace")
        kind = u("I")
        if kind == 8:
            yield key, take(u("Q")).decode("utf-8", "replace")
        else:
            skip(kind)


def _template(text: str, where: str) -> list[dict]:
    m = TEMPLATE.search(text)
    return [finding("template-code-execution", "critical", f"the chat template in {where} uses {m.group(0)!r}, which reaches Python internals",
                    file=where)] if m else []


def _broken(name: str, why) -> dict:
    return finding("broken-header", "medium", f"{name}: {why}; do not load it", file=name)


def scan_file(p: Path, name: str) -> tuple[list[dict], "str | None"]:
    """-> (findings, note or None)."""
    ext, size = p.suffix.lower(), p.stat().st_size
    with p.open("rb") as fh:
        head = fh.read(8)
        fh.seek(0)
        if head[:4] == b"PK\x03\x04":
            try:
                return scan_zip(p, name)[0], None
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, EOFError) as exc:
                return [_broken(name, f"broken archive ({exc})")], None
        if ext == ".safetensors":
            n = struct.unpack("<Q", head)[0] if len(head) == 8 else -1
            if not 0 < n <= min(size - 8, 100_000_000):
                return [_broken(name, "header length does not fit the file")], None
            fh.seek(8)
            try:
                doc = json.loads(fh.read(n))
                ends = [t["data_offsets"][1] for k, t in doc.items() if k != "__metadata__"]
            except (ValueError, KeyError, TypeError, IndexError, AttributeError):
                return [_broken(name, "header is not valid")], None
            return ([_broken(name, "tensor data outside the file")] if ends and max(ends) > size - 8 - n else []), None
        if head[:4] == b"GGUF":
            out = []
            try:
                for key, val in gguf_strings(fh, size):
                    if "chat_template" in key:
                        out += _template(val, name)
            except (ValueError, struct.error) as exc:
                out.append(_broken(name, exc))
            return out, None
        if ext in (".h5", ".hdf5"):
            return ([finding("keras-lambda-layer", "high", f"{name} has a Lambda layer, which holds Python code", file=name)]
                    if LAMBDA.search(fh.read(CAP)) else []), None
        if ext == ".onnx":
            for m in LOCATION.finditer(fh.read(CAP)):
                loc = m.group(2)[:m.group(1)[0]].decode("ascii", "replace")
                if loc.startswith(("/", "\\")) or ".." in loc or loc[1:2] == ":":
                    return [finding("external-data-path", "high", f"{name} reads weights from {loc!r}, outside its own folder", file=name)], None
            return [], None
        if ext == ".jinja":
            return _template(fh.read(4_000_000).decode("utf-8", "replace"), name), None
        if p.name.lower() in CONFIGS:
            try:
                doc = json.loads(fh.read(64_000_000))
            except ValueError:
                return [], f"{name} is not valid JSON; its content is unknown"
            out = []
            if isinstance(doc, dict):
                if doc.get("auto_map"):
                    out.append(finding("repository-code-required", "medium", f"{name}: auto_map names Python code in the model repository; read "
                                       "that code before trusting it", file=name))
                t = doc.get("chat_template")
                for x in t if isinstance(t, list) else [t]:
                    out += _template(str(x.get("template") if isinstance(x, dict) else x), name) if x else []
            return out, None
        out, was = scan_pickle(fh, name)
        return out, None if was else f"{name}: not a pickle or known model format; its content is unknown"


def collect(args):
    files = []
    for item in args.path:
        p = Path(item)
        if p.is_dir():
            files += [(f, f.relative_to(p).as_posix()) for f in sorted(p.rglob("*")) if f.is_file()
                      and (f.suffix.lower() in PICKLE_EXT | OTHER_EXT or f.name.lower() in CONFIGS)]
        elif p.is_file():
            files.append((p, p.name))
        else:
            raise InputError(f"not found: {p}")
    if not files:
        raise InputError("no model files found")
    findings, notes, comps = [], [], []
    for p, name in files:
        f, note = scan_file(p, name)
        findings += f
        if note:
            notes.append(note)
        if args.aibom:
            h = hashlib.sha256()
            with p.open("rb") as fh:
                for block in iter(lambda: fh.read(1 << 20), b""):
                    h.update(block)
            comps.append({"type": "machine-learning-model", "bom-ref": name, "name": name,
                          "hashes": [{"alg": "SHA-256", "content": h.hexdigest()}],
                          "properties": [{"name": "secai:format", "value": p.suffix.lower().lstrip(".") or p.name},
                                         {"name": "secai:size", "value": str(p.stat().st_size)}]})
    if args.aibom:
        Path(args.aibom).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": comps}, indent=2)
                                    + "\n", encoding="utf-8")
    if any(p.suffix.lower() in PICKLE_EXT for p, _ in files):
        notes.append("pickle files can hide what they call; nothing found is not proof of safety, safetensors is the safer format")
    return findings, {"files": len(files)}, notes


def main(argv: "list[str] | None" = None) -> int:
    def configure(ap):
        ap.add_argument("--path", action="append", required=True, help="model file or directory (repeatable)")
        ap.add_argument("--aibom", help="write an AI bill of materials (CycloneDX JSON)")
    return run(argv, doc="Find code execution in AI model files without loading them.", schema=SCHEMA, configure=configure, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
