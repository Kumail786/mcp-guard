"""Command-line interface.

mcp-guard run    -c guard.yaml [--transport stdio|http] [--host H --port P]
mcp-guard check  -c guard.yaml [--connect]
mcp-guard audit verify FILE
mcp-guard audit tail FILE [-n 20]
mcp-guard scan [FILE]            # score text for prompt-injection signals
"""

from __future__ import annotations

import argparse
import hmac
import json
import sys
from pathlib import Path

import anyio

from mcp_guard import __version__
from mcp_guard.audit import verify
from mcp_guard.config import ConfigError, GuardConfig, load_config
from mcp_guard.sanitizer import HeuristicScanner


class StaticTokenVerifier:
    """Bearer tokens from the config. Each token's scopes are the tiers that client may use.

    Any ``mcp.server.auth.provider.TokenVerifier`` (for example one that checks OAuth JWTs)
    can replace this; the proxy only reads ``client_id`` and ``scopes`` from the token.
    """

    def __init__(self, cfg: GuardConfig):
        self.clients = cfg.http.clients

    async def verify_token(self, token: str):
        from mcp.server.auth.provider import AccessToken

        for c in self.clients:
            if hmac.compare_digest(token.encode(), c.token.encode()):
                return AccessToken(token=token, client_id=c.name, scopes=[t.value for t in c.tiers])
        return None


async def _run_stdio(cfg: GuardConfig) -> None:
    from mcp.server.stdio import stdio_server

    from mcp_guard.proxy import GuardProxy

    async with GuardProxy(cfg) as proxy:
        server = proxy.build_server()
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())


async def _run_http(cfg: GuardConfig) -> None:
    import uvicorn
    from mcp.server.auth.settings import AuthSettings

    from mcp_guard.proxy import GuardProxy

    async with GuardProxy(cfg) as proxy:
        server = proxy.build_server()
        kwargs = {}
        if cfg.http.clients:
            kwargs["token_verifier"] = StaticTokenVerifier(cfg)
            kwargs["auth"] = AuthSettings(
                issuer_url=f"http://{cfg.http.host}:{cfg.http.port}", resource_server_url=None
            )
        elif cfg.http.host not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit("refusing to serve without auth on a non-loopback address; add http.clients")
        app = server.streamable_http_app(streamable_http_path=cfg.http.path, host=cfg.http.host, **kwargs)
        config = uvicorn.Config(app, host=cfg.http.host, port=cfg.http.port, log_level="warning")
        await uvicorn.Server(config).serve()


async def _check_connect(cfg: GuardConfig) -> None:
    from mcp_guard.approval import DenyApprover
    from mcp_guard.audit import AuditLog
    from mcp_guard.proxy import GuardProxy

    audit = AuditLog("/dev/null") if Path("/dev/null").exists() else None
    async with GuardProxy(cfg, approver=DenyApprover(), audit=audit) as proxy:
        print(f"{'tool':28} {'upstream':10} {'tier':12} {'tier action':12} listed")
        for name, info in sorted(proxy.tools.items()):
            tier = proxy.policy.tier_of(info)
            print(
                f"{name:28} {info.upstream:10} {tier.value:12} {cfg.tier_actions[tier].value:12} "
                f"{'yes' if proxy.policy.is_listed(name) else 'HIDDEN'}"
            )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcp-guard", description="Policy proxy for MCP servers")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the proxy")
    r.add_argument("-c", "--config", required=True)
    r.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    r.add_argument("--host")
    r.add_argument("--port", type=int)

    c = sub.add_parser("check", help="validate a config")
    c.add_argument("-c", "--config", required=True)
    c.add_argument("--connect", action="store_true", help="start upstreams and print each tool's tier")

    a = sub.add_parser("audit", help="audit log tools")
    asub = a.add_subparsers(dest="audit_cmd", required=True)
    v = asub.add_parser("verify")
    v.add_argument("file")
    t = asub.add_parser("tail")
    t.add_argument("file")
    t.add_argument("-n", type=int, default=20)

    s = sub.add_parser("scan", help="score text for prompt-injection signals")
    s.add_argument("file", nargs="?")
    s.add_argument("--threshold", type=float, default=3.0)

    args = p.parse_args(argv)

    if args.cmd in ("run", "check"):
        try:
            cfg = load_config(args.config)
        except (ConfigError, FileNotFoundError) as e:
            print(f"config error: {e}", file=sys.stderr)
            return 2
        if args.cmd == "check":
            print(
                f"ok: {len(cfg.upstreams)} upstream(s), {len(cfg.rules)} rule(s), audit -> {cfg.audit.path}"
            )
            if args.connect:
                anyio.run(_check_connect, cfg)
            return 0
        if args.host:
            cfg.http.host = args.host
        if args.port:
            cfg.http.port = args.port
        anyio.run(_run_stdio if args.transport == "stdio" else _run_http, cfg)
        return 0

    if args.cmd == "audit":
        if args.audit_cmd == "verify":
            ok, n, msg = verify(args.file)
            print(f"{'OK' if ok else 'FAILED'}: {n} entries checked; {msg}")
            return 0 if ok else 1
        lines = Path(args.file).read_text().splitlines()[-args.n :]
        for line in lines:
            e = json.loads(line)
            print(
                f"{e.get('seq'):>6} {e.get('ts', '')[:19]} {e.get('event', ''):10} {e.get('principal', '')!s:14} "
                f"{e.get('tool', '')!s:24} {e.get('decision', '')!s:9} {e.get('latency_ms', {}).get('total', '')}"
            )
        return 0

    if args.cmd == "scan":
        text = Path(args.file).read_text() if args.file else sys.stdin.read()
        res = HeuristicScanner(args.threshold).scan_text(text)
        print(json.dumps({**res.summary(), "hits": [h.__dict__ for h in res.hits]}, indent=2))
        return 1 if res.flagged else 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
