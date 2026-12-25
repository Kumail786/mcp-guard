"""The proxy: an MCP server in front, MCP clients to each upstream behind.

    MCP client ──► [ list filter ─ policy ─ approval ─ upstream call ─ secret scrub ─ sanitiser ─ audit ] ──► MCP server(s)

Only tools are proxied. Resources and prompts are not forwarded in this version (see
README, Limitations), because each of them is another path for untrusted content and
needs its own policy before it is safe to pass through.
"""

from __future__ import annotations

import logging
import math
import os
import shutil
import sys
import time
import uuid
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp.types as types
from mcp import Client, MCPError, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server, ServerRequestContext
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.shared.exceptions import ConnectionClosedError

from mcp_guard import __version__
from mcp_guard.approval import ApprovalRequest, ApprovalResult, Approver, make_approver
from mcp_guard.audit import AuditLog
from mcp_guard.classifier import ClaudeCliClassifier
from mcp_guard.config import GuardConfig, Tier
from mcp_guard.policy import Action, Decision, PolicyEngine, ToolInfo, matches_any
from mcp_guard.sanitizer import SanitizeOutcome, Sanitizer, ScanResult, quarantine_notice

log = logging.getLogger("mcp_guard.proxy")


def is_strict_json(obj: Any, depth: int = 0) -> bool:
    """True if ``obj`` survives a JSON round trip unchanged: str keys, finite numbers, no
    tuples/bytes/sets. Depth is capped so a pathological payload cannot exhaust the stack."""
    if depth > 200:
        return False
    if obj is None or isinstance(obj, (bool, str, int)):
        return True
    if isinstance(obj, float):
        return math.isfinite(obj)
    if isinstance(obj, list):
        return all(is_strict_json(v, depth + 1) for v in obj)
    if isinstance(obj, dict):
        return all(isinstance(k, str) and is_strict_json(v, depth + 1) for k, v in obj.items())
    return False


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
        dry_run: bool = False,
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
            sanitizer = Sanitizer(
                cfg.sanitizer.mode, cfg.sanitizer.threshold, clf, lc.combine, cfg.sanitizer.heuristics
            )
        self.sanitizer = sanitizer
        self.upstream_overrides = upstream_overrides or {}
        self.dry_run = dry_run
        self.audit_failed: str | None = None
        self.clients: dict[str, Client] = {}
        self.tools: dict[str, ToolInfo] = {}
        self.tool_defs: dict[str, types.Tool] = {}
        self.instructions: str | None = None
        self.session_id = uuid.uuid4().hex[:12]
        self._stack: AsyncExitStack | None = None
        self._tg: Any = None
        self._stops: dict[str, anyio.Event] = {}
        self._broken: dict[str, float] = {}
        self._reconnect_locks: dict[str, anyio.Lock] = {}
        self._last_reconnect: dict[str, float] = {}
        self.reconnects: dict[str, int] = {}
        self._secrets = {k: v for k, v in cfg.secret_values().items() if len(v) >= 4}

    # ------------------------------------------------------------------ lifecycle
    # Each upstream connection lives in its own task (an "owner"), so a broken connection can be
    # replaced from whichever task notices the failure: anyio requires a context to be exited by
    # the task that entered it.
    def _client_for(self, name: str, stack: AsyncExitStack) -> Client:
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
        http = httpx2.AsyncClient(headers=up.headers, timeout=httpx2.Timeout(60.0, read=300.0))
        stack.push_async_callback(http.aclose)
        # keep_open_on_network_error: a network error fails that one request (ConnectionClosedError)
        # instead of tearing down the whole session; call() then retires the connection anyway.
        return Client(
            streamable_http_client(up.url or "", http_client=http, keep_open_on_network_error=True),
            cache=None,
            validate_tool_results=False,
        )

    async def _upstream_owner(self, name: str, *, task_status: Any = anyio.TASK_STATUS_IGNORED) -> None:
        stop = anyio.Event()
        started = False
        try:
            async with AsyncExitStack() as stack:
                client = await stack.enter_async_context(self._client_for(name, stack))
                task_status.started((client, stop))
                started = True
                await stop.wait()
        except Exception as e:  # noqa: BLE001 - includes ExceptionGroup from the transport
            if not started:
                raise
            log.warning(
                "upstream connection ended",
                extra={"upstream": name, "error": f"{type(e).__name__}: {e}"[:300]},
            )
        finally:
            if started and not stop.is_set():
                self._broken[name] = time.monotonic()

    async def _connect(self, name: str) -> None:
        assert self._tg is not None
        try:
            client, stop = await self._tg.start(self._upstream_owner, name)
        except OSError as e:
            raise RuntimeError(f"upstream '{name}' failed to start: {e}") from e
        self.clients[name] = client
        self._stops[name] = stop
        self._broken.pop(name, None)

    def _mark_broken(self, name: str) -> None:
        """Retire a connection after a transport failure; the next call to it reconnects."""
        self._broken[name] = time.monotonic()
        stop = self._stops.pop(name, None)
        if stop is not None:
            stop.set()

    async def _client(self, name: str) -> Client:
        """The upstream client, reconnecting first if the last connection broke (at most one
        attempt per second per upstream). The call that hit the failure is never retried:
        tools may not be idempotent."""
        if name not in self._broken:
            return self.clients[name]
        async with self._reconnect_locks.setdefault(name, anyio.Lock()):
            if name in self._broken:
                if time.monotonic() - self._last_reconnect.get(name, 0.0) < 1.0:
                    raise ConnectionError(
                        f"upstream '{name}' is unavailable (reconnect attempted under 1 s ago)"
                    )
                self._last_reconnect[name] = time.monotonic()
                await self._connect(name)
                self.reconnects[name] = self.reconnects.get(name, 0) + 1
                log.warning(
                    "upstream reconnected", extra={"upstream": name, "reconnects": self.reconnects[name]}
                )
        return self.clients[name]

    async def __aenter__(self) -> GuardProxy:
        self._stack = AsyncExitStack()
        await self._stack.__aenter__()
        try:
            self._tg = await self._stack.enter_async_context(anyio.create_task_group())
            for name in self.cfg.upstreams:
                await self._connect(name)
            await self.refresh_tools()
            log.info(
                "upstreams connected",
                extra={"upstreams": list(self.clients), "tools": len(self.tools), "session": self.session_id},
            )
        except BaseException:
            for stop in self._stops.values():
                stop.set()
            await self._stack.__aexit__(None, None, None)
            raise
        return self

    async def __aexit__(self, *exc: Any) -> None:
        for stop in list(self._stops.values()):
            stop.set()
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

    def _write_audit(self, entry: dict[str, Any]) -> bool:
        """Write one audit entry. If the log cannot be written, the proxy stops executing calls
        (fail closed): a call that cannot be audited must not run."""
        try:
            self.audit.write(entry)
            return True
        except Exception as e:  # noqa: BLE001 - disk full, permissions, closed fd, ...
            self.audit_failed = f"{type(e).__name__}: {e}"
            log.error(
                "audit log write failed; refusing all further tool calls", extra={"error": self.audit_failed}
            )
            return False

    async def call(
        self,
        name: str,
        args: dict[str, Any] | None,
        *,
        principal: str | None = None,
        principal_tiers: list[Tier] | None = None,
    ) -> types.CallToolResult:
        """Decide, (maybe) ask for approval, forward, scrub, sanitise and audit one tool call.

        Never raises for a bad call or a failing dependency: every outcome, including policy,
        approver, upstream and sanitiser failures, is one audit entry and an error result.
        """
        t0 = time.perf_counter()
        if self.audit_failed:
            return self._error(f"mcp-guard: audit log unavailable ({self.audit_failed}); refusing all calls")
        args = args if args is not None else {}
        principal = principal or self.cfg.principal
        tool = self.tools.get(name)
        # Policy and approval must see exactly what the upstream will receive. Values with no
        # strict-JSON form (NaN, Infinity, non-string keys) can be rewritten in transit (for
        # example to null), so refuse them before any check instead of approving one value
        # and sending another.
        if not is_strict_json(args):
            decision = Decision(
                Action.DENY,
                self.policy.tier_of(tool) if tool else None,
                ("arguments must be strict JSON (no NaN or Infinity, string keys only)",),
                stage="schema",
            )
        else:
            try:
                decision = self.policy.decide(tool, name, args, principal_tiers)
            except Exception as e:  # noqa: BLE001 - a policy bug must fail closed, not crash
                log.exception("policy engine error", extra={"tool": name})
                decision = Decision(Action.DENY, None, (f"policy error: {type(e).__name__}",), stage="error")
        t_policy = time.perf_counter()
        entry: dict[str, Any] = {
            "event": "tool_call",
            "session": self.session_id,
            "principal": principal,
            "tool": name,
            "upstream": tool.upstream if tool else None,
            "tier": decision.tier.value if decision.tier else None,
            "args_hash": self.audit.digest(args),
            "arg_names": sorted(str(k) for k in args) if isinstance(args, dict) else None,
            "policy": {
                "action": decision.action.value,
                "stage": decision.stage,
                "reasons": list(decision.reasons),
                "rule_ids": list(decision.rule_ids),
            },
        }
        if self.dry_run:
            entry["dry_run"] = True
        lat: dict[str, float] = {"policy": _ms(t0, t_policy)}

        def finish(decision_label: str, result: types.CallToolResult) -> types.CallToolResult:
            entry["decision"] = decision_label
            lat["total"] = _ms(t0, time.perf_counter())
            entry["latency_ms"] = lat
            log.debug(
                "tool call",
                extra={"tool": name, "principal": principal, "decision": decision_label, "ms": lat["total"]},
            )
            if not self._write_audit(entry):
                return self._error(
                    "mcp-guard: the audit log could not be written; the call result is withheld"
                )
            return result

        if decision.action == Action.APPROVE:
            ta = time.perf_counter()
            req = ApprovalRequest(
                principal, name, decision.tier.value if decision.tier else "?", args, decision.reasons
            )
            try:
                res = await self.approver.request(req)
            except Exception as e:  # noqa: BLE001 - a broken approver means "no"
                log.exception("approver error", extra={"tool": name})
                res = ApprovalResult(False, f"error:{self.approver.mode}", f"{type(e).__name__}: {e}"[:200])
            lat["approval"] = _ms(ta, time.perf_counter())
            entry["approval"] = {
                "mode": self.approver.mode,
                "approved": res.approved,
                "approver": res.approver,
                "note": res.note,
            }
            if not res.approved:
                return finish(
                    "rejected",
                    self._error(
                        f"mcp-guard: this call needs human approval and was not approved "
                        f"({'; '.join(decision.reasons)}). Do not retry it; tell the user it needs a human."
                    ),
                )
        elif decision.action == Action.DENY:
            return finish("denied", self._error(f"mcp-guard denied this call: {'; '.join(decision.reasons)}"))

        assert tool is not None
        label = "allowed" if decision.action == Action.ALLOW else "approved"
        if self.dry_run:
            return finish(
                label,
                types.CallToolResult(
                    content=[
                        types.TextContent(type="text", text=f"mcp-guard dry run: this call would be {label}")
                    ]
                ),
            )
        tu = time.perf_counter()
        try:
            client = await self._client(tool.upstream)
            result = await client.call_tool(tool.upstream_name, args)
        except Exception as e:  # noqa: BLE001 - MCPError, transport errors, timeouts
            lat["upstream"] = _ms(tu, time.perf_counter())
            entry["upstream_error"] = f"{type(e).__name__}: {e}"[:300]
            if isinstance(e, ConnectionClosedError) or not isinstance(e, MCPError):
                # The connection itself failed (not a tool or protocol error from the server):
                # retire it so the next call reconnects.
                if tool.upstream not in self._broken:
                    self._mark_broken(tool.upstream)
                log.warning("upstream call failed", extra={"tool": name, "error": entry["upstream_error"]})
            return finish(label, self._error(f"upstream error: {e}"))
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
            try:
                outcome = await self.sanitizer.sanitize(texts)
            except Exception as e:  # noqa: BLE001 - fail closed: withhold the result
                log.exception("sanitiser error", extra={"tool": name})
                outcome = SanitizeOutcome(
                    [quarantine_notice(ScanResult(0.0, True))], ScanResult(0.0, True), "quarantine"
                )
                san_summary["error"] = f"{type(e).__name__}: {e}"[:200]
            san_summary.update(
                {"action": outcome.action, "redactions": outcome.redactions, **outcome.scan.summary()}
            )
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
        entry["result_is_error"] = bool(result.is_error)
        entry["sanitizer"] = san_summary
        if leaked:
            entry["secrets_scrubbed"] = leaked
        return finish(label, result)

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

        def tool_input_schema(name: str) -> dict[str, Any] | None:
            # Lets the SDK validate Mcp-Param-* headers on streamable HTTP without running the
            # tools/list handler (and writing a list_tools audit entry) on every tools/call.
            d = proxy.tool_defs.get(name)
            return dict(d.input_schema) if d is not None and proxy.policy.is_listed(name) else None

        return Server(
            self.cfg.server_name,
            version=__version__,
            instructions=self.instructions,
            get_tool_input_schema=tool_input_schema,
            on_list_tools=on_list_tools,
            on_call_tool=on_call_tool,
        )
