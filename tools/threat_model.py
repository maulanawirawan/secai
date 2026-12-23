"""[F70-family][SAFETY: read-only] threat-model loader — per-program context.

Inspired by the anthropics/oss-scanner pattern (research docs/RISET-OSS-SCANNER-
2026-10.md): program owners can include a threat_model.md (where
untrusted input enters, scope, severity guidance, what is accepted).
SecAI uses it as OPERATOR TRIAGE CONTEXT + a report summary —
WITHOUT changing the verdict ladder or classification (still from evidence).

Fail-closed rules (research pattern §2):
- the file is optional: missing = the loader returns None (not an error);
- paths are always resolved INSIDE the programs/ folder — symlink/path
  traversal out of the folder is DENIED;
- size bounded to 64 KB (larger = denied + an audit line);
- output always carries a sha256 (document version traceability) + the
  markdown section titles (a content map without putting the whole text in meta).
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = ROOT / "programs"
MAX_BYTES = 64 * 1024
H1_RE = re.compile(r"^#\s+(.+)$", re.M)
H2_RE = re.compile(r"^##\s+(.+)$", re.M)


def _resolve_inside(programs_dir: Path, path: Path) -> Path | None:
    """Resolve the path and make sure it stays INSIDE programs_dir.
    Symlink/traversal out = None (denied, not an error)."""
    try:
        resolved = path.resolve()
    except OSError:
        return None
    try:
        resolved.relative_to(programs_dir.resolve())
    except ValueError:
        return None
    return resolved


def load_path(path: str | Path, root: Path | None = None) -> dict | None:
    """Load one threat model file from a direct path (for reports).
    Fail-closed like load_for_program: bounded 64 KB, safe decode,
    hash; missing file → None. Paths outside programs/ ARE ALLOWED
    here because the source is the operator themselves (--threat-model)."""
    root = (Path(root) if root else ROOT).resolve()
    resolved = (Path(path) if Path(path).is_absolute() else root / path).resolve()
    if not resolved.is_file():
        return None
    try:
        raw = resolved.read_bytes()
    except OSError as exc:
        return {"rejected": f"unreadable: {exc}", "path": str(resolved)}
    if len(raw) > MAX_BYTES:
        return {"rejected": f"size {len(raw)} > {MAX_BYTES} bytes — denied",
                "path": str(resolved)}
    text = raw.decode("utf-8", errors="replace")
    title = (H1_RE.search(text) or [None, ""])[1].strip() if H1_RE.search(text) else ""
    sections = [h.strip() for h in H2_RE.findall(text)]
    try:
        shown = str(resolved.relative_to(root))
    except ValueError:
        shown = str(resolved)
    return {
        "path": shown,
        "sha256": hashlib.sha256(raw).hexdigest()[:16],
        "bytes": len(raw),
        "title": title or resolved.stem,
        "sections": sections[:12],
        "text": text,
    }


def load_for_program(program: dict, programs_dir: Path | None = None,
                     root: Path | None = None) -> dict | None:
    """Load the threat model for one programs/index.json entry.

    Source: the program's `threat_model` field (relative to root) → default
    `programs/<id>/threat_model.md`. The file MUST be INSIDE the
    programs/ folder (a field pointing outside = denied). Returns:
      {path, sha256, bytes, title, sections, text}
    None when missing; a `rejected` dict when denied (size, escape,
    path outside programs/) — the caller records it as an
    audit line, not a scan failure.
    """
    root = (Path(root) if root else ROOT).resolve()
    pdir = (Path(programs_dir) if programs_dir else root / "programs").resolve()
    rel = program.get("threat_model") or str(Path("programs") / str(program.get("id", "")) / "threat_model.md")
    path = (root / rel) if not Path(rel).is_absolute() else Path(rel)
    resolved = _resolve_inside(pdir, path)
    if resolved is None:
        return {"rejected": "path outside programs/ — denied", "path": rel}
    if not resolved.is_file():
        return None
    try:
        raw = resolved.read_bytes()
    except OSError as exc:
        return {"rejected": f"unreadable: {exc}", "path": rel}
    if len(raw) > MAX_BYTES:
        return {"rejected": f"size {len(raw)} > {MAX_BYTES} bytes — denied",
                "path": rel}
    text = raw.decode("utf-8", errors="replace")
    title = (H1_RE.search(text) or [None, ""])[1].strip() if H1_RE.search(text) else ""
    sections = [h.strip() for h in H2_RE.findall(text)]
    try:
        shown = str(resolved.relative_to(root))
    except ValueError:
        shown = str(resolved)
    return {
        "path": shown,
        "sha256": hashlib.sha256(raw).hexdigest()[:16],
        "bytes": len(raw),
        "title": title or resolved.stem,
        "sections": sections[:12],
        "text": text,
    }


def summarize(meta: dict | None, max_chars: int = 600) -> str | None:
    """Short summary for reports: title + list of sections."""
    if not meta or meta.get("rejected") or not meta.get("text"):
        return None
    parts = [f"Threat model: {meta.get('title', '')}"]
    if meta.get("sections"):
        parts.append("Sections: " + "; ".join(meta["sections"][:8]))
    out = "\n".join(parts)
    return out[:max_chars]
