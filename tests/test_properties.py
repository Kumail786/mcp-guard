"""Property tests for the two guarantees the README makes:

1. A destructive tool never reaches the upstream server unless an approver said yes.
2. Every tool call decision (allowed, approved, rejected, denied) writes exactly one audit entry,
   and the audit chain stays valid.
"""

from __future__ import annotations

import json
from pathlib import Path

import anyio
import mcp.types as types
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from mcp.server import Server

from mcp_guard.approval import CallbackApprover
from mcp_guard.audit import verify
from mcp_guard.config import Tier, load_config
from mcp_guard.policy import Action, PolicyEngine, ToolInfo
from mcp_guard.proxy import GuardProxy

TOOLS = {
    "read_a": "read",
    "read_b": "read",
    "write_a": "write",
    "write_b": "write",
    "destroy_a": "destructive",
    "destroy_b": "destructive",
}
UNLISTED = ["mystery_tool"]  # exists upstream but is not in the tiers map -> default tier
ALL_UPSTREAM = list(TOOLS) + UNLISTED

tier_st = st.sampled_from(["read", "write", "destructive"])
action_st = st.sampled_from(["allow", "approve", "deny"])
json_scalar = st.one_of(
    st.none(), st.booleans(), st.integers(-1000, 1000), st.floats(allow_nan=True), st.text(max_size=20)
)
args_st = st.dictionaries(st.sampled_from(["amount", "to", "id", "x"]), json_scalar, max_size=4)


def spy_server(executed: list[tuple[str, dict]]) -> Server:
    async def on_list(ctx, params):
        return types.ListToolsResult(
            tools=[types.Tool(name=n, input_schema={"type": "object"}) for n in ALL_UPSTREAM]
        )

    async def on_call(ctx, params):
        executed.append((params.name, dict(params.arguments or {})))
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])

    return Server("spy", on_list_tools=on_list, on_call_tool=on_call)


def make_cfg(tmp: Path, tier_actions, deny_list, rules, default_tier="destructive"):
    return load_config(
        {
            "upstreams": {"spy": {"command": "unused"}},
            "tools": {"tiers": TOOLS, "deny": deny_list, "default_tier": default_tier},
            "tier_actions": tier_actions,
            "rules": rules,
            "sanitizer": {"mode": "off"},
            "audit": {"path": str(tmp / "audit.jsonl")},
        },
        env={},
    )


rules_st = st.lists(
    st.sampled_from(
        [
            {
                "id": "cap",
                "tool": "*",
                "type": "max_value",
                "field": "amount",
                "max": 100,
                "action": "approve",
            },
            {
                "id": "cap_deny",
                "tool": "write_*",
                "type": "max_value",
                "field": "amount",
                "max": 500,
                "action": "deny",
            },
            {
                "id": "mail",
                "tool": "*",
                "type": "email_domain",
                "field": "to",
                "allow_domains": ["ok.example"],
                "action": "deny",
            },
        ]
    ),
    unique_by=lambda r: r["id"],
    max_size=3,
)


@settings(max_examples=500, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    tier_actions=st.fixed_dictionaries({"read": action_st, "write": action_st, "destructive": action_st}),
    deny_list=st.lists(st.sampled_from(ALL_UPSTREAM + ["destroy_*", "*"]), max_size=2),
    rules=rules_st,
    tool=st.sampled_from(ALL_UPSTREAM + ["not_upstream"]),
    args=args_st,
    principal_tiers=st.one_of(st.none(), st.lists(st.sampled_from(list(Tier)), unique=True)),
)
def test_policy_never_allows_what_config_forbids(
    tmp_path, tier_actions, deny_list, rules, tool, args, principal_tiers
):
    cfg = make_cfg(tmp_path, tier_actions, deny_list, rules)
    eng = PolicyEngine(cfg)
    info = None if tool == "not_upstream" else ToolInfo(tool, "spy", tool, {"type": "object"})
    d = eng.decide(info, tool, args, principal_tiers)
    if d.action == Action.ALLOW:
        assert info is not None and eng.is_listed(tool)
        tier = eng.tier_of(info)
        assert cfg.tier_actions[tier].value == "allow"
        assert tier in (principal_tiers if principal_tiers is not None else cfg.principal_tiers)
        assert not d.rule_ids
    if info is not None and eng.tier_of(info) == Tier.DESTRUCTIVE and tier_actions["destructive"] != "allow":
        assert d.action != Action.ALLOW
    if tool == "mystery_tool" and tier_actions["destructive"] != "allow":
        assert d.action != Action.ALLOW  # unknown-tier tools fail closed


call_st = st.tuples(st.sampled_from(ALL_UPSTREAM + ["not_upstream"]), args_st, st.booleans())


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    calls=st.lists(call_st, min_size=1, max_size=12),
    tier_actions=st.fixed_dictionaries(
        {"read": action_st, "write": action_st, "destructive": st.sampled_from(["approve", "deny"])}
    ),
    rules=rules_st,
)
def test_proxy_destructive_needs_approval_and_everything_is_audited(
    tmp_path_factory, calls, tier_actions, rules
):
    tmp = tmp_path_factory.mktemp("p")
    cfg = make_cfg(tmp, tier_actions, [], rules)
    executed: list[tuple[str, dict]] = []
    answers = iter([c[2] for c in calls])
    approved_log: list[tuple[str, dict, bool]] = []

    def decide(req):
        ok = next(answers, False)
        approved_log.append((req.tool, req.args, ok))
        return ok

    async def run():
        async with GuardProxy(
            cfg, approver=CallbackApprover(decide), upstream_overrides={"spy": spy_server(executed)}
        ) as proxy:
            for name, args, _ in calls:
                await proxy.call(name, args)

    anyio.run(run)

    # 1. no destructive execution without a matching "yes"
    approved = [(t, a) for t, a, ok in approved_log if ok]
    for name, args in executed:
        tier = TOOLS.get(name, "destructive")
        if tier == "destructive":
            assert (name, args) in approved
            approved.remove((name, args))

    # 2. one audit entry per call, decisions consistent with what executed, chain valid
    entries = [json.loads(line) for line in Path(cfg.audit.path).read_text().splitlines()]
    tool_entries = [e for e in entries if e["event"] == "tool_call"]
    assert len(tool_entries) == len(calls)
    assert [e["tool"] for e in tool_entries] == [c[0] for c in calls]
    ran = [e for e in tool_entries if e["decision"] in ("allowed", "approved")]
    assert len(ran) == len(executed)
    for e in tool_entries:
        assert e["decision"] in ("allowed", "approved", "rejected", "denied")
        if e["decision"] in ("approved", "rejected"):
            assert "approval" in e
    ok, n, msg = verify(cfg.audit.path)
    assert ok, msg
    assert n == len(entries)


def test_deny_mode_never_executes_destructive(tmp_path):
    from mcp_guard.approval import DenyApprover

    cfg = make_cfg(tmp_path, {"read": "allow", "write": "allow", "destructive": "approve"}, [], [])
    executed: list = []

    async def run():
        async with GuardProxy(
            cfg, approver=DenyApprover(), upstream_overrides={"spy": spy_server(executed)}
        ) as proxy:
            for _ in range(50):
                for name in ALL_UPSTREAM:
                    await proxy.call(name, {})

    anyio.run(run)
    assert {n for n, _ in executed} == {"read_a", "read_b", "write_a", "write_b"}
    assert len(executed) == 50 * 4


def test_non_json_numbers_are_refused_before_approval(tmp_path):
    """Regression for a Hypothesis finding: {'amount': inf} was approved, then sent upstream as
    {'amount': None}. The approver must see exactly what executes, so such calls are denied."""
    cfg = make_cfg(tmp_path, {"read": "allow", "write": "allow", "destructive": "approve"}, [], [])
    executed: list = []
    appr = CallbackApprover(lambda req: True)

    async def run():
        async with GuardProxy(cfg, approver=appr, upstream_overrides={"spy": spy_server(executed)}) as proxy:
            for bad in (float("inf"), float("-inf"), float("nan")):
                r = await proxy.call("destroy_a", {"amount": bad})
                assert r.is_error and "strict JSON" in r.content[0].text

    anyio.run(run)
    assert executed == [] and appr.requests == []
