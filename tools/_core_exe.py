"""Where the native core is: one answer for every tool that starts it.

The file is called secai.exe on Windows and secai everywhere else. Three
tools looked for secai.exe on every system and never found the core on Linux
or macOS.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = "cargo build --release --manifest-path core-rs/Cargo.toml"


def core_exe() -> Path:
    """The release binary, built or not. The variable SECAI_EXE overrides it."""
    env = os.environ.get("SECAI_EXE")
    if env:
        return Path(env)
    name = "secai.exe" if sys.platform == "win32" else "secai"
    return ROOT / "core-rs" / "target" / "release" / name
