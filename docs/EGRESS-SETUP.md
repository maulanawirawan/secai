# EGRESS SETUP — how to build your own proxy pool (F20c)

> The `--proxies`/`--proxy` features need a REAL egress endpoint on another
> machine. A proxy running on the same laptop **does not change the exit
> IP** — useless for rotation. This guide builds one in 5–15 minutes.

## Principles

- The **exit IP** is decided by the machine the proxy runs on. N different
  IPs = N machines (cheap VPS/hosting, ±$3/month per IP).
- **Application identity** (User-Agent) is handled by `--ua browser`.
- **Audit**: `data.sources` records which proxy each skill went through
  (credentials are redacted automatically). The evidence stays accountable
  even when the egress rotates.

## Recipe 1 — SSH SOCKS tunnel (fastest, nothing to install on the VPS)

Have SSH access to any VPS (Vultr/DigitalOcean/a local ISP VPS)? One
command = one socks5 proxy:

```bash
# on your machine, one tunnel per VPS (different local ports):
ssh -N -D 1080 user@vps1.example &
ssh -N -D 1081 user@vps2.example &
```

`proxies.txt`:
```
socks5://127.0.0.1:1080
socks5://127.0.0.1:1081
```

Required: `pip install pysocks` on this machine (skills set up socks5
support automatically; without PySocks there is a loud warning on stderr
and requests go out directly — not silently).

## Recipe 2 — HTTP proxy on a VPS (zero Python dependencies)

On each VPS (Debian/Ubuntu), pick one:

**tinyproxy (lightest):**
```bash
apt install -y tinyproxy
# /etc/tinyproxy/tinyproxy.conf:
#   Port 9001
#   Allow <your-home-IP>/32     # do NOT leave it open to the public!
systemctl restart tinyproxy
```

**squid:**
```bash
apt install -y squid
# /etc/squid/squid.conf:
#   http_port 9002
#   acl myip src <your-home-IP>/32
#   http_access allow myip
#   http_access deny all
systemctl restart squid
```

`proxies.txt`:
```
http://vps1.example:9001
http://vps2.example:9002
```

If you need authentication: `http://user:pass@vps:port` (credentials are
redacted automatically in the merged doc and never reach the result files).

## Recipe 3 — one VPS, many IPs (extra IPs on the same NIC)

A VPS with several IPs (add-on IPs / failover IPs) can run several
tinyproxy instances with `Bind <ip-per-instance>` — one machine, N egress
points. Cheap for a small rotation (3–5 IPs).

## Anti-patterns (do NOT)

1. **Free public proxy lists** — free proxies are run by strangers: the
   traffic can be seen/altered (MITM), 90% die within hours, and their IPs
   are often already on blocklists. For scans whose results become a
   security report, this opens the door to evidence manipulation.
2. **A proxy on your own laptop / local Docker** — the exit IP is still
   your home IP; no rotation happens.
3. **An open proxy without an allowlist/auth** — your VPS becomes someone
   else's proxy within hours (abuse), and its IP gets blocklisted.

## Usage

```bash
secai scan --mode tier0 --domain example.com --target https://example.com/ \
    --proxies proxies.txt --ua browser
```

Check the result: `data.sources[*].proxy` in findings.json shows the egress
per skill; `data.low_profile.strategy` = "round-robin-per-skill".
