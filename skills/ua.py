"""Central network identity for every skill (F20): UA + egress.

User-Agent: the tool's default identity (honest in the target's logs);
override via env SECAI_UA — the orchestrator fills it from the --ua
flag (profile 'browser' for black-box testing of your own assets).

Egress/proxy: orchestrator --proxy / --proxies fill env
HTTP_PROXY/HTTPS_PROXY/ALL_PROXY for the skill process. http(s)
proxies are supported by stock urllib; socks5 proxies need PySocks —
this module installs it automatically on import (see
_configure_socks_proxy).

No built-in IP/fingerprint rotation — the egress pool belongs to the
operator (see docs/EGRESS-SETUP.md for how to build one).
"""
import os
import sys

DEFAULT_UA = "secai-audit/0.1"

# Profile 'browser': a realistic UA string so the target's response does
# not differ from what a real visitor sees (black-box accuracy).
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/126.0.0.0 Safari/537.36")


def user_agent() -> str:
    """Active UA: env SECAI_UA > default. The value 'browser' in the env
    expands to the Chrome profile (used by orchestrator --ua browser)."""
    override = os.environ.get("SECAI_UA", "").strip()
    if not override:
        return DEFAULT_UA
    if override.lower() == "browser":
        return BROWSER_UA
    return override


def _configure_socks_proxy() -> None:
    """Stock urllib only supports http(s) proxies in the env — socks5 is
    silently ignored. If the run's egress is socks5 (from --proxies),
    install PySocks as the default socket. Without PySocks: a loud
    warning on stderr (fail-loud, not silent)."""
    for var in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                "HTTP_PROXY", "http_proxy"):
        val = os.environ.get(var, "").strip()
        if not val.startswith("socks5://"):
            continue
        rest = val[len("socks5://"):]
        userinfo = None
        if "@" in rest:
            userinfo, rest = rest.rsplit("@", 1)
        host, _, port = rest.partition(":")
        try:
            import socks  # PySocks
        except ImportError:
            print(
                "[ua] socks5 egress detected but PySocks is missing "
                "(pip install pysocks) — requests GO OUT DIRECTLY with "
                "no proxy (not silently via the real IP unnoticed)",
                file=sys.stderr)
            return
        if userinfo and ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
            socks.set_default_proxy(socks.SOCKS5, host, int(port or 1080),
                                    username=user, password=pwd)
        else:
            socks.set_default_proxy(socks.SOCKS5, host, int(port or 1080))
        import socket
        socket.socket = socks.socksocket
        return


_configure_socks_proxy()
