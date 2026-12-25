"""HTTP front end: bearer tokens map to callers, and each token's scopes are the tiers it may use."""

from __future__ import annotations

import socket

import anyio
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.auth.settings import AuthSettings

from mcp_guard.approval import AutoApprover
from mcp_guard.cli import StaticTokenVerifier
from mcp_guard.proxy import GuardProxy


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.anyio
async def test_http_tokens_and_scopes(make_cfg, upstreams):
    port = free_port()
    cfg = make_cfg(
        http={
            "port": port,
            "clients": [
                {"name": "dashboard", "token": "tok-read-only-0001", "tiers": ["read"]},
                {
                    "name": "support-bot",
                    "token": "tok-support-0002",
                    "tiers": ["read", "write", "destructive"],
                },
            ],
        }
    )
    async with GuardProxy(cfg, approver=AutoApprover(), upstream_overrides=upstreams) as proxy:
        server = proxy.build_server()
        app = server.streamable_http_app(
            streamable_http_path="/mcp",
            host="127.0.0.1",
            token_verifier=StaticTokenVerifier(cfg),
            auth=AuthSettings(issuer_url=f"http://127.0.0.1:{port}", resource_server_url=None),
        )
        uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        async with anyio.create_task_group() as tg:
            tg.start_soon(uv.serve)
            while not uv.started:
                await anyio.sleep(0.02)
            url = f"http://127.0.0.1:{port}/mcp"

            async with httpx2.AsyncClient() as raw:
                r = await raw.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                assert r.status_code == 401

            async def call(token, tool, args):
                http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
                async with http, Client(streamable_http_client(url, http_client=http)) as c:
                    return await c.call_tool(tool, args)

            r = await call("tok-read-only-0001", "get_order", {"order_id": "O5001"})
            assert not r.is_error
            r = await call(
                "tok-read-only-0001", "issue_refund", {"order_id": "O5001", "amount": 1, "reason": "x"}
            )
            assert r.is_error and "not allowed to use write tools" in r.content[0].text
            r = await call(
                "tok-support-0002", "issue_refund", {"order_id": "O5001", "amount": 1, "reason": "x"}
            )
            assert not r.is_error
            # One session, many calls: header validation must not run tools/list per call.
            http = httpx2.AsyncClient(headers={"Authorization": "Bearer tok-support-0002"})
            async with http, Client(streamable_http_client(url, http_client=http), cache=None) as c:
                for _ in range(5):
                    assert not (await c.call_tool("get_order", {"order_id": "O5001"})).is_error
            uv.should_exit = True

    import json
    from pathlib import Path

    entries = [json.loads(x) for x in Path(cfg.audit.path).read_text().splitlines()]
    principals = [e["principal"] for e in entries if e["event"] == "tool_call"]
    assert principals == ["dashboard", "dashboard", "support-bot"] + ["support-bot"] * 5
    # Regression (scale-up): the SDK validated Mcp-Param-* headers by calling the tools/list
    # handler on every tools/call, which doubled the audit log and the work per call.
    assert sum(e["event"] == "list_tools" for e in entries) <= 4
