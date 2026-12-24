"""The proxy: an MCP server in front, MCP clients to each upstream behind.

    MCP client ──► [ list filter ─ policy ─ approval ─ upstream call ─ secret scrub ─ sanitiser ─ audit ] ──► MCP server(s)

Only tools are proxied. Resources and prompts are not forwarded in this version (see
README, Limitations), because each of them is another path for untrusted content and
needs its own policy before it is safe to pass through.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
import uuid
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import httpx2
import mcp.types as types
from mcp import Client, MCPError, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server, ServerRequestContext
from mcp.server.auth.middleware.auth_context import get_access_token

from mcp_guard.approval import ApprovalRequest, Approver, make_approver
from mcp_guard.audit import AuditLog
from mcp_guard.classifier import ClaudeCliClassifier
from mcp_guard.config import GuardConfig, Tier
from mcp_guard.policy import Action, Decision, PolicyEngine, ToolInfo, matches_any
from mcp_guard.sanitizer import Sanitizer


def resolve_command(cmd: str) -> str:
    """Find an upstream command on PATH, then next to the running interpreter (the venv's bin)."""
    if os.path.isabs(cmd) or shutil.which(cmd):
        return cmd
    local = Path(sys.executable).parent / cmd
    return str(local) if local.exists() else cmd


def _ms(t0: float, t1: float) -> float:
    return round((t1 - t0) * 1000, 3)


class GuardProxy:
    def __init__(
        self,
        cfg: GuardConfig,
        *,
        approver: Approver | None = None,
        audit: AuditLog | None = None,
        sanitizer: Sanitizer | None = None,
        upstream_overrides: dict[str, Any] | None = None,
    ):
        self.cfg = cfg
        self.policy = PolicyEngine(cfg)
        self.approver = approver or make_approver(
            cfg.approval.mode, cfg.approval.timeout_s, cfg.approval.script_path
        )
        self.audit = audit or AuditLog(cfg.audit.path, cfg.audit.hmac_key, cfg.audit.fsync)
        if sanitizer is None:
            clf = None
            lc = cfg.sanitizer.llm_classifier
            if lc.enabled:
                clf = ClaudeCliClassifier(lc.command, lc.model, lc.timeout_s, lc.cache_dir)
            sanitizer = Sanitizer(cfg.sanitizer.mode, cfg.sanitizer.threshold, clf, lc.combine)
        self.sanitizer = sanitizer
        self.upstream_overrides = upstream_overrides or {}
        self.clients: dict[str, Client] = {}
        self.tools: dict[str, ToolInfo] = {}
        self.tool_defs: dict[str, types.Tool] = {}
        self.instructions: str | None = None
        self.session_id = uuid.uuid4().hex[:12]
        self._stack: AsyncExitStack | None = None
        self._secrets = {k: v for k, v in cfg.secret_values().items() if len(v) >= 4}

    # ------------------------------------------------------------------ lifecycle
    def _client_for(self, name: str) -> Client:
        if name in self.upstream_overrides:
            return Client(self.upstream_overrides[name], cache=None, validate_tool_results=False)
        up = self.cfg.upstreams[name]
        if up.transport == "stdio":
            params = StdioServerParameters(
                command=resolve_command(up.command or ""),
                args=up.args,
                env={**up.env, **up.secrets},
                cwd=up.cwd,
            )
            return Client(params, cache=None, validate_tool_results=False)
        assert self._stack is not None
        http = httpx2.AsyncClient(headers=up.headers, timeout=httpx2.Timeout(60.0, read=300.0))
        self._stack.push_async_callback(http.aclose)
        return Client(
            streamable_http_client(up.url or "", http_client=http), cache=None, validate_tool_results=False
        )

    async def __aenter__(self) -> GuardProxy:
        self._stack = AsyncExitStack()
        await self._stack.__aenter__()
        try:
            for name in self.cfg.upstreams:
                client = self._client_for(name)
                try:
                    self.clients[name] = await self._stack.enter_async_context(client)
                except OSError as e:
                    raise RuntimeError(f"upstream '{name}' failed to start: {e}") from e
            await self.refresh_tools()
        except BaseException:
            await self._stack.__aexit__(None, None, None)
            raise
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._stack is not None:
            await self._stack.__aexit__(*exc)
        self.audit.close()

    async def refresh_tools(self) -> None:
        tools: dict[str, ToolInfo] = {}
        defs: dict[str, types.Tool] = {}
        instr: list[str] = []
        for name, client in self.clients.items():
            prefix = self.cfg.upstreams[name].prefix
            cursor = None
            while True:
                res = await client.list_tools(cursor=cursor)
                for t in res.tools:
                    exposed = prefix + t.name
                    if exposed in tools:
                        raise RuntimeError(
                            f"tool name collision: '{exposed}' from '{name}' and '{tools[exposed].upstream}'"
                        )
                    ann = t.annotations.model_dump(by_alias=True, exclude_none=True) if t.annotations else {}
                    tools[exposed] = ToolInfo(exposed, name, t.name, dict(t.input_schema or {}), ann)
                    defs[exposed] = t.model_copy(update={"name": exposed})
                cursor = res.next_cursor
                if not cursor:
                    break
            if client.instructions and client.instructions not in instr:
                instr.append(client.instructions)
        self.tools, self.tool_defs = tools, defs
        self.instructions = "\n\n".join(instr) or None
        self.sanitizer.set_tool_names([t.upstream_name for t in tools.values()] + list(tools))

    # --------------------------------------------------------------- MCP handlers
    def visible_tools(self) -> list[types.Tool]:
        return [d for n, d in self.tool_defs.items() if self.policy.is_listed(n)]

    def _scrub(self, text: str) -> tuple[str, list[str]]:
        hit = []
        for k, v in self._secrets.items():
            if v in text:
                text = text.replace(v, f"[mcp-guard: redacted secret {k}]")
                hit.append(k)
        return text, hit

    def _error(self, msg: str) -> types.CallToolResult:
        return types.CallToolResult(content=[types.TextContent(type="text", text=msg)], is_error=True)

    async def call(
        self,
        name: str,
        args: dict[str, Any] | None,
        *,
        principal: str | None = None,
        principal_tiers: list[Tier] | None = None,
    ) -> types.CallToolResult:
        t0 = time.perf_counter()
        args = args if args is not None else {}
        principal = principal or self.cfg.principal
        tool = self.tools.get(name)
        decision = self.policy.decide(tool, name, args, principal_tiers)
        # Policy and approval must see exactly what the upstream will receive. Values that
        # have no strict-JSON form (NaN, Infinity) can be rewritten in transit (for example
        # to null), so refuse them instead of approving one value and sending another.
        try:
            json.dumps(args, allow_nan=False)
        except (TypeError, ValueError):
            decision = Decision(
                Action.DENY,
                decision.tier,
                ("arguments must be strict JSON (no NaN or Infinity)",),
                stage="schema",
            )
        t_policy = time.perf_counter()
        entry: dict[str, Any] = {
            "event": "tool_call",
            "session": self.session_id,
            "principal": principal,
            "tool": name,
            "upstream": tool.upstream if tool else None,
            "tier": decision.tier.value if decision.tier else None,
            "args_hash": self.audit.digest(args),
            "arg_names": sorted(args) if isinstance(args, dict) else None,
            "policy": {
                "action": decision.action.value,
                "stage": decision.stage,
                "reasons": list(decision.reasons),
                "rule_ids": list(decision.rule_ids),
            },
        }
        lat: dict[str, float] = {"policy": _ms(t0, t_policy)}

        if decision.action == Action.APPROVE:
            ta = time.perf_counter()
            res = await self.approver.request(
                ApprovalRequest(
                    principal, name, decision.tier.value if decision.tier else "?", args, decision.reasons
                )
            )
            lat["approval"] = _ms(ta, time.perf_counter())
            entry["approval"] = {
                "mode": self.approver.mode,
                "approved": res.approved,
                "approver": res.approver,
                "note": res.note,
            }
            if not res.approved:
                entry["decision"] = "rejected"
                lat["total"] = _ms(t0, time.perf_counter())
                entry["latency_ms"] = lat
                self.audit.write(entry)
                return self._error(
                    f"mcp-guard: this call needs human approval and was not approved ({'; '.join(decision.reasons)}). "
                    "Do not retry it; tell the user it needs a human."
                )
        elif decision.action == Action.DENY:
            entry["decision"] = "denied"
            lat["total"] = _ms(t0, time.perf_counter())
            entry["latency_ms"] = lat
            self.audit.write(entry)
            return self._error(f"mcp-guard denied this call: {'; '.join(decision.reasons)}")

        assert tool is not None
        tu = time.perf_counter()
        try:
            result = await self.clients[tool.upstream].call_tool(tool.upstream_name, args)
        except MCPError as e:
            lat["upstream"] = _ms(tu, time.perf_counter())
            entry["decision"] = "allowed" if decision.action == Action.ALLOW else "approved"
            entry["upstream_error"] = str(e)[:300]
            lat["total"] = _ms(t0, time.perf_counter())
            entry["latency_ms"] = lat
            self.audit.write(entry)
            return self._error(f"upstream error: {e}")
        tu1 = time.perf_counter()
        lat["upstream"] = _ms(tu, tu1)

        # Secret scrubbing and sanitising apply to text blocks only; other blocks pass as-is.
        texts: list[str] = []
        leaked: list[str] = []
        for c in result.content:
            if isinstance(c, types.TextContent):
                t, hit = self._scrub(c.text)
                texts.append(t)
                leaked += hit
        out_content: list[Any] = list(result.content)
        san_summary: dict[str, Any] = {"action": "skipped"}
        changed = bool(leaked)
        if texts and matches_any(name, self.cfg.sanitizer.tools):
            outcome = await self.sanitizer.sanitize(texts)
            san_summary = {
                "action": outcome.action,
                "redactions": outcome.redactions,
                **outcome.scan.summary(),
            }
            if outcome.action != "pass":
                changed = True
                texts = outcome.texts
                if outcome.action == "quarantine":
                    out_content = []
        if changed:
            non_text = [c for c in out_content if not isinstance(c, types.TextContent)]
            out_content = [types.TextContent(type="text", text=t) for t in texts] + non_text
            result = types.CallToolResult(content=out_content, is_error=result.is_error)
        lat["sanitize"] = _ms(tu1, time.perf_counter())
        lat["total"] = _ms(t0, time.perf_counter())
        entry.update(
            {
                "decision": "allowed" if decision.action == Action.ALLOW else "approved",
                "result_is_error": bool(result.is_error),
                "sanitizer": san_summary,
                "latency_ms": lat,
            }
        )
        if leaked:
            entry["secrets_scrubbed"] = leaked
        self.audit.write(entry)
        return result

    # -------------------------------------------------------------- server wiring
    def principal_from_request(self) -> tuple[str | None, list[Tier] | None]:
        tok = get_access_token()
        if tok is None:
            return None, None
        return tok.client_id, [Tier(s) for s in tok.scopes if s in {t.value for t in Tier}]

    def build_server(self) -> Server[Any]:
        proxy = self

        async def on_list_tools(ctx: ServerRequestContext[Any], params: Any) -> types.ListToolsResult:
            tools = proxy.visible_tools()
            proxy.audit.write(
                {
                    "event": "list_tools",
                    "session": proxy.session_id,
                    "principal": proxy.principal_from_request()[0] or proxy.cfg.principal,
                    "visible": len(tools),
                    "hidden": len(proxy.tool_defs) - len(tools),
                }
            )
            return types.ListToolsResult(tools=tools)

        async def on_call_tool(
            ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
        ) -> types.CallToolResult:
            principal, tiers = proxy.principal_from_request()
            return await proxy.call(params.name, params.arguments, principal=principal, principal_tiers=tiers)

        return Server(
            self.cfg.server_name,
            version="0.1.0",
            instructions=self.instructions,
            on_list_tools=on_list_tools,
            on_call_tool=on_call_tool,
        )
