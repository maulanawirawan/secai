"""Thin sitecustomize entry for net-guard Phase 2-B.

Python imports a module named `sitecustomize` automatically at
startup. The Rust runner loads this module through a PYTHONPATH that includes
tools/net_guard. It only acts when SECAI_NET_GUARD=1 (see
core/net_guard.auto_install_from_env); without that env, plain Python —
manual skill behaviour is unchanged.

Importing core.net_guard needs the repo <root> on sys.path — the runner puts
the root on PYTHONPATH too. If the import fails in guard mode, write a
warning to stderr; the runner that verifies the audit log will flag the
skill as lacking guard evidence (next phase) — two-layer fail-closed.
"""
import sys

try:
    from core.net_guard import auto_install_from_env
    auto_install_from_env()
except Exception as _exc:  # pragma: no cover — startup path
    if sys.modules.get("secai_net_guard_expected"):
        print(f"WARN: sitecustomize net-guard failed: {_exc}",
              file=sys.stderr)
