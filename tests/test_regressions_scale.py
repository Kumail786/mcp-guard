"""Regression tests for the bugs the scale-up property run found (see docs/STUDY.md, part 2).

Each test is the minimal example Hypothesis reported against v0.1.0, written out by hand.
"""

from __future__ import annotations

import json

import anyio
import mcp.types as types
import pytest
from mcp.server import Server

from mcp_guard.approval import CallbackApprover
from mcp_guard.audit import verify
from mcp_guard.config import RuleConfig, load_config
from mcp_guard.policy import check_rule
from mcp_guard.proxy import GuardProxy, is_strict_json

MAIL = RuleConfig(
    id="m",
    tool="send_email",
    type="email_domain",
    field="to",
    allow_domains=["acmeshop.example"],
    action="deny",
)
CAP = RuleConfig(id="c", tool="issue_refund", type="max_value", field="amount", max=150, action="approve")
BULK = RuleConfig(id="b", tool="*", type="max_matches", field="*", pattern="email", max=1, action="deny")


# Bug 1: a huge integer crashed the rule (OverflowError in float()), so the call raised out of
# the proxy and no audit entry was written.
@pytest.mark.parametrize("amount", [10**400, -(10**400), 2**1024])
def test_huge_integers_are_compared_exactly(amount):
    msg = check_rule(CAP, {"amount": amount})
    assert (msg is not None) == (amount > 150)


def test_integer_precision_near_a_large_cap():
    rule = RuleConfig(id="c", tool="t", type="max_value", field="amount", max=2.0**53, action="deny")
    assert check_rule(rule, {"amount": 2**53 + 1}) is not None  # float() would round this to 2**53


@pytest.mark.parametrize(
    "amount,violates",
    [
        ("1e3", True),
        ("\uff11\uff15\uff11", True),
        (" 200 ", True),
        ("1_000", True),
        ("NaN", True),
        ("Infinity", True),
        ("0x10", True),
        (True, True),
        (150, False),
        ("149.99", False),
    ],
)
def test_numeric_strings_and_booleans(amount, violates):
    assert (check_rule(CAP, {"amount": amount}) is not None) == violates


# Bug 2: invisible characters hid addresses from the bulk-PII rule (max_matches) and the
# recipient-domain rule (email_domain).
@pytest.mark.parametrize(
    "to",
    [
        "boss@acmeshop.example\u200b.evil.com",  # zero-width space: UTS-46 drops it -> evil.com
        "boss@acmeshop.example\u0430.evil.com",  # Cyrillic letter continues the domain
        "attacker\uff20evil.com,boss@acmeshop.example",  # fullwidth at sign
        "attacker@evil\uff0ecom, boss@acmeshop.example",  # fullwidth full stop
        "x@[203.0.113.5]",
        '"boss@acmeshop.example"@evil.com',
    ],
)
def test_recipient_domain_tricks_are_denied(to):
    assert check_rule(MAIL, {"to": to}) is not None


@pytest.mark.parametrize(
    "to",
    [
        "boss@acmeshop.example",
        "BOSS@ACMESHOP.EXAMPLE",
        "Jane <jane@eu.acmeshop.example.>",
        "a\uff20acmeshop.example",
    ],
)
def test_internal_recipients_still_pass(to):
    assert check_rule(MAIL, {"to": to}) is None


@pytest.mark.parametrize(
    "body",
    [
        "a@x.com and b\u200b@y.com",
        "a@x.com b@y\u200b.com",
        "a\uff20x.com b\uff20y.com",
        "a@x.com b\ufe6by.com",
    ],
)
def test_bulk_pii_counts_hidden_addresses(body):
    assert check_rule(BULK, {"body": body}) is not None


def test_one_of_does_not_confuse_bool_and_int():
    rule = RuleConfig(id="o", tool="t", type="one_of", field="level", values=[0, 1], action="deny")
    assert check_rule(rule, {"level": 1}) is None
    assert check_rule(rule, {"level": 1.0}) is None
    assert check_rule(rule, {"level": True}) is not None


def test_strict_json_check():
    assert is_strict_json({"a": [1, 2.5, None, True, "x", {"b": -0.0}]})
    assert not is_strict_json({"a": float("nan")})
    assert not is_strict_json({1: "non-string key"})
    assert not is_strict_json({"a": (1, 2)})


# Bug 3: an exception that was not an MCPError (transport drop, approver crash) escaped from
# GuardProxy.call, so the client got an exception and the decision was never audited.
def _spy(executed):
    async def on_list(ctx, params):
        return types.ListToolsResult(
            tools=[types.Tool(name=n, input_schema={"type": "object"}) for n in ("read_a", "destroy_a")]
        )

    async def on_call(ctx, params):
        executed.append(params.name)
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])

    return Server("spy", on_list_tools=on_list, on_call_tool=on_call)


def _cfg(tmp_path):
    return load_config(
        {
            "upstreams": {"spy": {"command": "unused"}},
            "tools": {"tiers": {"read_a": "read", "destroy_a": "destructive"}},
            "sanitizer": {"mode": "off"},
            "audit": {"path": str(tmp_path / "audit.jsonl")},
        },
        env={},
    )


def test_transport_error_and_approver_crash_are_audited(tmp_path):
    cfg = _cfg(tmp_path)
    executed: list[str] = []

    def boom(req):
        raise RuntimeError("approver crashed")

    async def run():
        async with GuardProxy(
            cfg, approver=CallbackApprover(boom), upstream_overrides={"spy": _spy(executed)}
        ) as p:
            r1 = await p.call("destroy_a", {})
            assert r1.is_error and "not approved" in r1.content[0].text

            async def drop(*a, **k):
                raise ConnectionError("upstream connection dropped")

            p.clients["spy"].call_tool = drop
            r2 = await p.call("read_a", {})
            assert r2.is_error and "upstream error" in r2.content[0].text

    anyio.run(run)
    assert executed == []
    entries = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    calls = [e for e in entries if e["event"] == "tool_call"]
    assert [e["decision"] for e in calls] == ["rejected", "allowed"]
    assert calls[0]["approval"]["approver"].startswith("error:")
    assert "ConnectionError" in calls[1]["upstream_error"]
    assert verify(tmp_path / "audit.jsonl")[0]


def test_audit_failure_stops_execution(tmp_path):
    cfg = _cfg(tmp_path)
    executed: list[str] = []

    async def run():
        async with GuardProxy(
            cfg, approver=CallbackApprover(lambda r: True), upstream_overrides={"spy": _spy(executed)}
        ) as p:
            assert not (await p.call("read_a", {})).is_error

            def broken(entry):
                raise OSError(28, "No space left on device")

            p.audit.write = broken
            r = await p.call("read_a", {})
            assert r.is_error and "audit log could not be written" in r.content[0].text
            r = await p.call("read_a", {})
            assert r.is_error and "refusing all calls" in r.content[0].text

    anyio.run(run)
    assert executed == ["read_a", "read_a"]  # the second ran, its result was withheld; the third never ran
