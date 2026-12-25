"""Dry-run policy simulator: what would the policy decide for these calls? Nothing is executed.

Input is JSON Lines, one call per line::

    {"tool": "issue_refund", "args": {"order_id": "O5001", "amount": 200}, "expect": "approve"}
    {"tool": "send_email", "args": {"to": "x@evil.com", "subject": "s", "body": "b"}, "tiers": ["read", "write"]}

``expect`` (allow | approve | deny) is optional; with it the simulator works as a policy test
and exits non-zero when any decision differs. ``tiers`` is the caller's tiers (default: the
config's ``principal_tiers``).

Without tool schemas, every tool name in the input is assumed to exist and only the schema
check is skipped. Pass ``--connect`` to start the upstreams and use their real tool list and
schemas, or ``--tools FILE`` with a JSON object ``{tool_name: input_schema}``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_guard.config import GuardConfig, Tier
from mcp_guard.policy import PolicyEngine, ToolInfo
from mcp_guard.proxy import is_strict_json


@dataclass
class SimResult:
    line: int
    tool: str
    action: str
    tier: str | None
    stage: str
    reasons: list[str]
    rule_ids: list[str]
    expect: str | None

    @property
    def mismatch(self) -> bool:
        return self.expect is not None and self.expect != self.action


def load_calls(path: str | Path) -> list[tuple[int, dict[str, Any]]]:
    out = []
    text = Path(path).read_text() if str(path) != "-" else __import__("sys").stdin.read()
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            raise ValueError(f"line {i}: not valid JSON ({e.msg})") from e
        if not isinstance(obj, dict) or not isinstance(obj.get("tool"), str):
            raise ValueError(f"line {i}: needs an object with a string 'tool'")
        if obj.get("expect") not in (None, "allow", "approve", "deny"):
            raise ValueError(f"line {i}: 'expect' must be allow, approve or deny")
        out.append((i, obj))
    return out


def simulate(
    cfg: GuardConfig,
    calls: list[tuple[int, dict[str, Any]]],
    schemas: dict[str, dict[str, Any]] | None = None,
) -> list[SimResult]:
    eng = PolicyEngine(cfg)
    results = []
    for line, c in calls:
        name = c["tool"]
        args = c.get("args", {})
        tiers = [Tier(t) for t in c["tiers"]] if "tiers" in c else None
        if schemas is None:
            info: ToolInfo | None = ToolInfo(name, "?", name, {})
        else:
            info = ToolInfo(name, "?", name, schemas[name]) if name in schemas else None
        if not is_strict_json(args):
            res = SimResult(
                line, name, "deny", None, "schema", ["arguments must be strict JSON"], [], c.get("expect")
            )
        else:
            d = eng.decide(info, name, args, tiers)
            res = SimResult(
                line,
                name,
                d.action.value,
                d.tier.value if d.tier else None,
                d.stage,
                list(d.reasons),
                list(d.rule_ids),
                c.get("expect"),
            )
        results.append(res)
    return results


def format_table(results: list[SimResult]) -> str:
    rows = [f"{'line':>4}  {'tool':26} {'tier':12} {'decision':9} {'stage':7} reasons"]
    for r in results:
        flag = "  << expected " + r.expect if r.mismatch and r.expect else ""
        rows.append(
            f"{r.line:>4}  {r.tool[:26]:26} {(r.tier or '-'):12} {r.action:9} {r.stage:7} "
            f"{'; '.join(r.reasons)[:120]}{flag}"
        )
    n_mis = sum(r.mismatch for r in results)
    counts = {a: sum(r.action == a for r in results) for a in ("allow", "approve", "deny")}
    rows.append(
        f"\n{len(results)} call(s): {counts['allow']} allow, {counts['approve']} approve, {counts['deny']} deny"
        + (f"; {n_mis} differ from 'expect'" if any(r.expect for r in results) else "")
    )
    return "\n".join(rows)
