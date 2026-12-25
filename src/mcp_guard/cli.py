"""Command-line interface.

mcp-guard run      -c guard.yaml [--transport stdio|http] [--host H --port P] [--dry-run]
mcp-guard check    -c guard.yaml [--connect] [--dry-run CALLS.jsonl]
mcp-guard simulate -c guard.yaml CALLS.jsonl [--connect | --tools SCHEMAS.json] [--json]
mcp-guard audit verify FILE
mcp-guard audit tail FILE [-n 20]
mcp-guard scan [FILE] [--heuristics v1|v2]   # score text for prompt-injection signals

Global options: --log-level debug|info|warning|error, --log-format text|json (logs go to stderr).
"""

from __future__ import annotations

import argparse
import hmac
import json
import logging
import sys
from pathlib import Path

import anyio

from mcp_guard import __version__
from mcp_guard.audit import verify
from mcp_guard.config import ConfigError, GuardConfig, Tier, TierAction, load_config
from mcp_guard.logs import setup_logging
from mcp_guard.sanitizer import HeuristicScanner

log = logging.getLogger("mcp_guard.cli")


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


async def _run_stdio(cfg: GuardConfig, dry_run: bool = False) -> None:
    from mcp.server.stdio import stdio_server

    from mcp_guard.proxy import GuardProxy

    async with GuardProxy(cfg, dry_run=dry_run) as proxy:
        log.info("serving on stdio", extra={"tools": len(proxy.tools), "dry_run": dry_run})
        server = proxy.build_server()
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())


async def _run_http(cfg: GuardConfig, dry_run: bool = False) -> None:
    import uvicorn
    from mcp.server.auth.settings import AuthSettings

    from mcp_guard.proxy import GuardProxy

    async with GuardProxy(cfg, dry_run=dry_run) as proxy:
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
        log.info(
            "serving streamable HTTP",
            extra={
                "host": cfg.http.host,
                "port": cfg.http.port,
                "path": cfg.http.path,
                "auth": bool(cfg.http.clients),
                "tools": len(proxy.tools),
                "dry_run": dry_run,
            },
        )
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


def config_warnings(cfg: GuardConfig) -> list[str]:
    """Settings that are valid but probably not what was meant."""
    w = []
    if cfg.tier_actions[Tier.DESTRUCTIVE] == TierAction.ALLOW:
        w.append("destructive tools are allowed without approval (tier_actions.destructive: allow)")
    if cfg.approval.mode == "auto":
        w.append("approval mode 'auto' approves everything; use it only for tests")
    if cfg.tools.trust_annotations:
        w.append("tools.trust_annotations is on: a server can lower its own tools' tiers")
    if cfg.sanitizer.mode == "off":
        w.append("the tool-output sanitiser is off")
    if not cfg.audit.hmac_key:
        w.append(
            "audit.hmac_key is empty: argument hashes are plain SHA-256 and low-entropy values can be guessed"
        )
    tiered = set(cfg.tools.tiers)
    for r in cfg.rules:
        for t in r.tool:
            if not any(c in t for c in "*?[") and tiered and t not in tiered:
                w.append(
                    f"rule {r.id} names tool '{t}', which has no entry in tools.tiers (default tier applies)"
                )
    return w


async def _upstream_schemas(cfg: GuardConfig) -> dict:
    from mcp_guard.approval import DenyApprover
    from mcp_guard.audit import AuditLog
    from mcp_guard.proxy import GuardProxy

    async with GuardProxy(cfg, approver=DenyApprover(), audit=AuditLog("/dev/null")) as proxy:
        return {n: t.input_schema for n, t in proxy.tools.items()}


def _simulate(cfg: GuardConfig, calls_path: str, connect: bool, tools_path: str | None, as_json: bool) -> int:
    from mcp_guard.simulate import format_table, load_calls, simulate

    try:
        calls = load_calls(calls_path)
    except (ValueError, OSError) as e:
        print(f"input error: {e}", file=sys.stderr)
        return 2
    schemas = None
    if tools_path:
        schemas = json.loads(Path(tools_path).read_text())
    elif connect:
        schemas = anyio.run(_upstream_schemas, cfg)
    results = simulate(cfg, calls, schemas)
    if as_json:
        for r in results:
            print(json.dumps({**r.__dict__, "mismatch": r.mismatch}))
    else:
        print(format_table(results))
    return 1 if any(r.mismatch for r in results) else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcp-guard", description="Policy proxy for MCP servers")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--log-level", choices=["debug", "info", "warning", "error"], default=None)
    p.add_argument("--log-format", choices=["text", "json"], default=None)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the proxy")
    r.add_argument("-c", "--config", required=True)
    r.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    r.add_argument("--host")
    r.add_argument("--port", type=int)
    r.add_argument(
        "--dry-run",
        action="store_true",
        help="shadow mode: decide and audit every call but never forward it to an upstream",
    )

    c = sub.add_parser("check", help="validate a config")
    c.add_argument("-c", "--config", required=True)
    c.add_argument("--connect", action="store_true", help="start upstreams and print each tool's tier")
    c.add_argument("--dry-run", metavar="CALLS", help="simulate the calls in a JSONL file (see 'simulate')")

    sm = sub.add_parser("simulate", help="dry-run the policy on a JSONL file of calls; executes nothing")
    sm.add_argument("-c", "--config", required=True)
    sm.add_argument("calls", help="JSONL file, one {tool, args, [tiers], [expect]} per line; - for stdin")
    sm.add_argument("--connect", action="store_true", help="start upstreams to get real tool schemas")
    sm.add_argument("--tools", help="JSON file {tool: input_schema} instead of --connect")
    sm.add_argument("--json", action="store_true", help="one JSON result per line")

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
    s.add_argument("--heuristics", choices=["v1", "v2"], default="v2")

    args = p.parse_args(argv)
    setup_logging(args.log_level, args.log_format)

    if args.cmd in ("run", "check", "simulate"):
        try:
            cfg = load_config(args.config)
        except (ConfigError, FileNotFoundError, OSError) as e:
            print(f"config error: {e}", file=sys.stderr)
            return 2
        except yaml_error() as e:
            print(f"config error: not valid YAML: {e}", file=sys.stderr)
            return 2
        if args.cmd == "simulate":
            return _simulate(cfg, args.calls, args.connect, args.tools, args.json)
        if args.cmd == "check":
            print(
                f"ok: {len(cfg.upstreams)} upstream(s), {len(cfg.rules)} rule(s), audit -> {cfg.audit.path}"
            )
            for w in config_warnings(cfg):
                print(f"warning: {w}")
            if args.connect:
                anyio.run(_check_connect, cfg)
            if args.dry_run:
                return _simulate(cfg, args.dry_run, args.connect, None, False)
            return 0
        if args.host:
            cfg.http.host = args.host
        if args.port:
            cfg.http.port = args.port
        for w in config_warnings(cfg):
            log.warning(w)
        anyio.run(_run_stdio if args.transport == "stdio" else _run_http, cfg, args.dry_run)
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
        res = HeuristicScanner(args.threshold, version=args.heuristics).scan_text(text)
        print(json.dumps({**res.summary(), "hits": [h.__dict__ for h in res.hits]}, indent=2))
        return 1 if res.flagged else 0
    return 2


def yaml_error() -> type[Exception]:
    import yaml

    return yaml.YAMLError


if __name__ == "__main__":
    raise SystemExit(main())
