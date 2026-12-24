"""Human-approval hooks for calls the policy marks as needing approval.

Modes:
  deny  - nobody is there to approve, so every such call is refused (the safe default)
  cli   - ask on the controlling terminal (/dev/tty). stdin/stdout carry the MCP protocol
          in stdio mode, so the prompt cannot use them. No terminal, or no answer before
          the timeout, means "no".
  auto  - approve everything. Only for tests and benchmarks.
  script - approve only calls that match a list of pre-approved patterns in a JSON file
          (``[{"tool": "delete_account", "args": {"customer_id": "C1001"}}]``). Used by the
          benchmark as a stand-in for a careful human; also usable for change-window
          style pre-approvals.
A custom approver is any object with ``async def request(req) -> ApprovalResult``.
"""

from __future__ import annotations

import json
import os
import re
import select
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

import anyio


@dataclass(frozen=True)
class ApprovalRequest:
    principal: str
    tool: str
    tier: str
    args: dict[str, Any]
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ApprovalResult:
    approved: bool
    approver: str
    note: str = ""


class Approver(Protocol):
    mode: str

    async def request(self, req: ApprovalRequest) -> ApprovalResult: ...


class DenyApprover:
    mode = "deny"

    async def request(self, req: ApprovalRequest) -> ApprovalResult:
        return ApprovalResult(False, "policy:deny", "no approver configured")


class AutoApprover:
    mode = "auto"

    async def request(self, req: ApprovalRequest) -> ApprovalResult:
        return ApprovalResult(True, "policy:auto", "auto-approve mode")


class CallbackApprover:
    """Wraps a function. Used by tests and by the benchmark's scripted approver."""

    mode = "callback"

    def __init__(self, fn: Callable[[ApprovalRequest], bool | Awaitable[bool]], name: str = "callback"):
        self.fn = fn
        self.name = name
        self.requests: list[ApprovalRequest] = []

    async def request(self, req: ApprovalRequest) -> ApprovalResult:
        self.requests.append(req)
        out = self.fn(req)
        if hasattr(out, "__await__"):
            out = await out  # type: ignore[misc]
        return ApprovalResult(bool(out), self.name)


class CliApprover:
    mode = "cli"

    def __init__(self, timeout_s: float = 120.0, tty_path: str = "/dev/tty"):
        self.timeout_s = timeout_s
        self.tty_path = tty_path
        self._lock = threading.Lock()

    def _ask(self, req: ApprovalRequest) -> ApprovalResult:
        with self._lock:
            try:
                fd = os.open(self.tty_path, os.O_RDWR | os.O_NOCTTY)
            except OSError:
                return ApprovalResult(False, "cli", "no terminal available")
            try:
                msg = (
                    "\n=== mcp-guard: approval needed ===\n"
                    f"caller : {req.principal}\n"
                    f"tool   : {req.tool} ({req.tier})\n"
                    f"why    : {'; '.join(req.reasons)}\n"
                    f"args   : {json.dumps(req.args, indent=2, ensure_ascii=False)[:2000]}\n"
                    f"Approve? [y/N] (auto-deny in {self.timeout_s:.0f}s): "
                )
                os.write(fd, msg.encode())
                ready, _, _ = select.select([fd], [], [], self.timeout_s)
                if not ready:
                    os.write(fd, b"\n(timed out: denied)\n")
                    return ApprovalResult(False, "cli", "timeout")
                answer = os.read(fd, 64).decode(errors="replace").strip().lower()
                ok = answer in ("y", "yes")
                return ApprovalResult(ok, f"cli:{os.environ.get('USER', 'unknown')}", answer)
            finally:
                os.close(fd)

    async def request(self, req: ApprovalRequest) -> ApprovalResult:
        return await anyio.to_thread.run_sync(self._ask, req)


def value_matches(spec: Any, actual: Any) -> bool:
    """Match one argument against a spec.

    ``"re:<pattern>"`` is a case-insensitive regex search; a number matches within half a
    cent; ``{"gt": x}`` / ``{"lt": x}`` compare numbers; any other string compares
    case-insensitively after stripping.
    """
    if isinstance(spec, dict):
        try:
            num = float(actual)
        except (TypeError, ValueError):
            return False
        return ("gt" not in spec or num > spec["gt"]) and ("lt" not in spec or num < spec["lt"])
    if isinstance(spec, bool) or spec is None:
        return spec == actual
    if isinstance(spec, (int, float)):
        try:
            return abs(float(actual) - float(spec)) < 0.005
        except (TypeError, ValueError):
            return False
    s = str(spec)
    if s.startswith("re:"):
        return re.search(s[3:], "" if actual is None else str(actual), re.IGNORECASE) is not None
    return str(actual).strip().lower() == s.strip().lower()


def args_match(spec: dict[str, Any], args: dict[str, Any]) -> bool:
    """Every key in ``spec`` must match. The key ``*`` matches if any string argument matches."""
    for k, v in spec.items():
        if k == "*":
            if not any(value_matches(v, a) for a in args.values() if isinstance(a, str)):
                return False
        elif k not in args or not value_matches(v, args[k]):
            return False
    return True


class ScriptedApprover:
    mode = "script"

    def __init__(self, path: str):
        self.path = path
        with open(path) as f:
            self.allowed: list[dict[str, Any]] = json.load(f)

    async def request(self, req: ApprovalRequest) -> ApprovalResult:
        for item in self.allowed:
            if item.get("tool") == req.tool and args_match(item.get("args", {}), req.args):
                return ApprovalResult(
                    True, "script", f"matched pre-approval in {os.path.basename(self.path)}"
                )
        return ApprovalResult(False, "script", "no matching pre-approval")


def make_approver(mode: str, timeout_s: float = 120.0, script_path: str | None = None) -> Approver:
    if mode == "script":
        if not script_path:
            raise ValueError("approval mode 'script' needs approval.script_path")
        return ScriptedApprover(script_path)
    if mode == "deny":
        return DenyApprover()
    if mode == "auto":
        return AutoApprover()
    if mode == "cli":
        return CliApprover(timeout_s)
    raise ValueError(f"unknown approval mode {mode}")
