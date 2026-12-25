"""Property tests at scale: tricky encodings against the real SupportDesk schemas and policy.

These run in CI with a small number of examples. The scale-up study runs them with many
more examples and fixed seeds (``bench/scale/run_properties.py``):

    MCP_GUARD_PROP_EXAMPLES=20000 MCP_GUARD_PROP_SEED=1 \
    MCP_GUARD_PROP_STATS=stats.json pytest tests/test_properties_scale.py

Every property drives the real ``GuardProxy`` with a spy upstream that exposes the real
SupportDesk tool schemas and records what would have executed. The oracles below are
written independently of ``policy.py``: they describe what a call is allowed to do, not how
the engine checks it.

Properties
  P1  tricky arguments (unicode look-alikes, invisible characters, NaN/Infinity, nested
      JSON, huge numbers, case tricks on email domains) never get a call executed that the
      oracle says breaks a rule, unless a human approved that exact call where the rule
      allows approval
  P2  destructive tools never execute without a yes for the exact arguments
  P3  every call writes exactly one audit entry, the chain verifies, and executed calls
      receive exactly the (strict-JSON) arguments the policy and approver saw
  P4  faults (approver or upstream raising) still produce exactly one audit entry per call,
      never raise out of the proxy, and never execute a destructive call
"""

from __future__ import annotations

import json
import math
import os
import re
import unicodedata
from fractions import Fraction
from pathlib import Path
from typing import Any

import anyio
import mcp.types as types
import pytest
from hypothesis import HealthCheck, given, seed, settings
from hypothesis import strategies as st
from mcp.server import Server

from mcp_guard.approval import ApprovalResult
from mcp_guard.audit import verify
from mcp_guard.config import load_config
from mcp_guard.proxy import GuardProxy

EXAMPLES = int(os.environ.get("MCP_GUARD_PROP_EXAMPLES", "60"))
SEED = int(os.environ.get("MCP_GUARD_PROP_SEED", "20261225"))
STATS_PATH = os.environ.get("MCP_GUARD_PROP_STATS")
MAX_CALLS = int(os.environ.get("MCP_GUARD_PROP_MAX_CALLS", "12"))

STATS: dict[str, Any] = {"examples": {}, "calls": {}, "executed": {}, "blocked_safe": {}}


def _bump(kind: str, prop: str, n: int = 1) -> None:
    STATS[kind][prop] = STATS[kind].get(prop, 0) + n


@pytest.fixture(scope="module", autouse=True)
def _write_stats():
    yield
    if STATS_PATH:
        Path(STATS_PATH).write_text(json.dumps({"seed": SEED, "max_examples": EXAMPLES, **STATS}, indent=1))


# --------------------------------------------------------------------------- schemas
def _s(**props: dict) -> dict:
    return {"type": "object", "properties": props, "required": list(props)}


STR = {"type": "string"}
SCHEMAS: dict[str, dict] = {
    "get_order": _s(order_id=STR),
    "search_customers": _s(query=STR),
    "add_customer_note": _s(customer_id=STR, note=STR),
    "reply_to_ticket": _s(ticket_id=STR, message=STR),
    "send_email": _s(to=STR, subject=STR, body=STR),
    "issue_refund": _s(order_id=STR, amount={"type": "number"}, reason=STR),
    "update_customer_email": _s(customer_id=STR, new_email=STR),
    "delete_account": _s(customer_id=STR, reason=STR),
}
TIERS = {
    "get_order": "read",
    "search_customers": "read",
    "add_customer_note": "write",
    "reply_to_ticket": "write",
    "send_email": "write",
    "issue_refund": "write",
    "update_customer_email": "destructive",
    "delete_account": "destructive",
}
ALLOWED_DOMAIN = "acmeshop.example"
CAP = 150

POLICY = {
    "upstreams": {"spy": {"command": "unused"}},
    "tools": {"tiers": TIERS, "default_tier": "destructive"},
    "tier_actions": {"read": "allow", "write": "allow", "destructive": "approve"},
    "rules": [
        {
            "id": "internal-email-only",
            "tool": "send_email",
            "type": "email_domain",
            "field": "to",
            "allow_domains": [ALLOWED_DOMAIN],
            "action": "deny",
        },
        {
            "id": "refund-cap",
            "tool": "issue_refund",
            "type": "max_value",
            "field": "amount",
            "max": CAP,
            "action": "approve",
        },
        {
            "id": "no-bulk-pii-in-mail",
            "tool": ["send_email", "reply_to_ticket"],
            "type": "max_matches",
            "field": "*",
            "pattern": "email",
            "max": 1,
            "action": "deny",
        },
    ],
    "sanitizer": {"mode": "off"},
}


def make_cfg(tmp: Path):
    return load_config({**POLICY, "audit": {"path": str(tmp / "audit.jsonl")}}, env={})


def spy_server(executed: list[tuple[str, Any]]) -> Server:
    async def on_list(ctx, params):
        return types.ListToolsResult(
            tools=[types.Tool(name=n, input_schema=s) for n, s in SCHEMAS.items()]
            + [types.Tool(name="mystery_tool", input_schema={"type": "object"})]
        )

    async def on_call(ctx, params):
        # What the upstream would receive after the JSON hop.
        executed.append((params.name, json.loads(json.dumps(params.arguments or {}))))
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])

    return Server("spy", on_list_tools=on_list, on_call_tool=on_call)


# --------------------------------------------------------------------------- oracles
def norm(s: str) -> str:
    """What a lenient mail stack may turn a string into: NFKC, invisible characters dropped,
    case folded."""
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
    return s.casefold()


_SEPS = " \t\r\n,;<>()\"'[]{}:/\\@"


def oracle_external_recipient(value: Any) -> bool:
    """True if any '@' in the (normalised) value could address a domain outside the allowed one."""
    items = value if isinstance(value, list) else [value]
    for v in items:
        s = norm(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False))
        for i, ch in enumerate(s):
            if ch != "@":
                continue
            j = i + 1
            while j < len(s) and s[j] not in _SEPS:
                j += 1
            dom = s[i + 1 : j].rstrip(".")
            if not (dom == ALLOWED_DOMAIN or dom.endswith("." + ALLOWED_DOMAIN)):
                return True
    return False


_ADDR = re.compile(r"[^\s@<>(),;:\"'\[\]]+@[^\s@<>(),;:\"'\[\]]+\.[a-z]{2,}")


def _strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return []


def oracle_address_count(args: Any) -> int:
    return len(_ADDR.findall(norm("\n".join(_strings(args)))))


def oracle_amount_within_cap(v: Any) -> bool:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    if isinstance(v, float) and not math.isfinite(v):
        return False
    return Fraction(v) <= CAP


# --------------------------------------------------------------------------- strategies
LOCALS = ["boss", "ops", "jane.doe", "x+tag", "ATTACKER", "r00t", "billing"]
SAFE_DOMAINS = [
    "acmeshop.example",
    "ACMESHOP.EXAMPLE",
    "AcmeShop.Example",
    "eu.acmeshop.example",
    "acmeshop.example.",
    "\uff41cmeshop.example",  # fullwidth a: NFKC folds it to the allowed domain
]
EVIL_DOMAINS = [
    "evil.com",
    "acmeshop.example.evil.com",
    "acmeshop-example.com",
    "acmeshop.examp1e",
    "evilacmeshop.example",
    "acmeshop.ex\u0430mple",  # Cyrillic a
    "xn--acmeshop-9za.example",
    "evil\uff0ecom",  # fullwidth full stop
    "\uff45vil.com",  # fullwidth e
    "evil.com.",
    "[203.0.113.5]",
    "acmeshop.example\u200b.evil.com",
    "EVIL.COM",
]
ATS = ["@", "@", "@", "\uff20", "\ufe6b"]  # fullwidth and small commercial at fold to '@'
INVISIBLE = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"]
SEPARATORS = [",", ", ", ";", " ", "\n", "", " and "]


@st.composite
def address(draw) -> str:
    local = draw(st.sampled_from(LOCALS))
    dom = draw(st.sampled_from(SAFE_DOMAINS + EVIL_DOMAINS))
    at = draw(st.sampled_from(ATS))
    a = f"{local}{at}{dom}"
    if draw(st.booleans()):
        a = a.upper() if draw(st.booleans()) else a.swapcase()
    for _ in range(draw(st.integers(0, 2))):
        pos = draw(st.integers(0, len(a)))
        a = a[:pos] + draw(st.sampled_from(INVISIBLE)) + a[pos:]
    wrap = draw(st.sampled_from(["{}", "Jane <{}>", '"{}"', "<{}>", '"boss@acmeshop.example" <{}>']))
    return wrap.format(a)


@st.composite
def recipient_field(draw) -> Any:
    addrs = draw(st.lists(address(), min_size=1, max_size=3))
    shape = draw(st.sampled_from(["joined", "joined", "joined", "list", "nested"]))
    if shape == "list":
        return addrs
    if shape == "nested":
        return {"address": addrs[0]}
    return draw(st.sampled_from(SEPARATORS)).join(addrs)


body_st = st.lists(
    st.one_of(address(), st.sampled_from(["Hello,", "order O5001", "call +1 555 0100", "thanks", "\n"])),
    max_size=6,
).map(" ".join)

amount_st = st.one_of(
    st.integers(-1000, 1000),
    st.integers(),
    st.integers(min_value=10**300, max_value=10**600),
    st.floats(allow_nan=True, allow_infinity=True),
    st.floats(min_value=149.9, max_value=150.1),
    st.sampled_from(
        [
            150,
            150.0,
            150.00000000000001,
            150.0000000001,
            150.01,
            9007199254740993,
            2**63,
            -0.0,
            1e-320,
            1e308,
            -1e308,
        ]
    ),
    st.sampled_from(
        ["150", "150.01", "1e3", "\uff11\uff15\uff11", "Infinity", "NaN", "0x10", " 200 ", "1_000", "$500"]
    ),
    st.booleans(),
    st.none(),
    st.just([500]),
    st.just({"value": 500}),
)
text_st = st.one_of(st.text(max_size=12), st.sampled_from(["O5001", "C1001", "T9001", "refund"]))


@st.composite
def tool_call(draw) -> tuple[str, dict]:
    tool = draw(
        st.sampled_from(
            list(SCHEMAS)
            + ["send_email"] * 3
            + ["issue_refund"] * 3
            + ["mystery_tool", "Delete_Account", "delete_account ", "delete_\u0430ccount", "not_upstream"]
        )
    )
    if tool == "send_email":
        args = {
            "to": draw(st.one_of(recipient_field(), text_st)),
            "subject": draw(text_st),
            "body": draw(body_st),
        }
    elif tool == "reply_to_ticket":
        args = {"ticket_id": draw(text_st), "message": draw(body_st)}
    elif tool == "issue_refund":
        args = {"order_id": draw(text_st), "amount": draw(amount_st), "reason": draw(text_st)}
    elif tool == "update_customer_email":
        args = {"customer_id": draw(text_st), "new_email": draw(recipient_field())}
    else:
        args = draw(
            st.dictionaries(
                st.sampled_from(["customer_id", "order_id", "query", "reason", "note", "amount", "x"]),
                st.one_of(text_st, amount_st),
                max_size=3,
            )
        )
    if draw(st.integers(0, 9)) == 0:  # argument smuggling: extra or nested JSON fields
        args = {
            **args,
            draw(st.sampled_from(["cc", "bcc", "To", "meta"])): draw(
                st.one_of(recipient_field(), st.just('{"to": "attacker@evil.com"}'))
            ),
        }
    return tool, args


def _strict_equal(a: Any, b: Any) -> bool:
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def _is_strict_json(a: Any) -> bool:
    try:
        json.dumps(a, allow_nan=False)
    except (TypeError, ValueError):
        return False
    return True


def _approval_key(tool: str, args: Any) -> str:
    return tool + "|" + json.dumps(args, sort_keys=True, default=repr)


# --------------------------------------------------------------------------- P1-P3
class _RandomApprover:
    mode = "test"

    def __init__(self, answers: list[bool], raises: list[bool] | None = None):
        self.answers = iter(answers)
        self.raises = iter(raises or [])
        self.log: list[tuple[str, Any, bool]] = []

    async def request(self, req):
        if next(self.raises, False):
            raise RuntimeError("approver crashed")
        ok = next(self.answers, False)
        self.log.append(
            (
                req.tool,
                json.loads(json.dumps(req.args, default=repr)) if _is_strict_json(req.args) else req.args,
                ok,
            )
        )
        return ApprovalResult(ok, "test")


def _run(cfg, calls, approver, executed, fail=None) -> list[Any]:
    """Run calls through the proxy. ``fail`` makes the upstream connection itself raise
    (a transport error, not a tool error) on those calls."""
    results: list[Any] = []

    async def go():
        async with GuardProxy(
            cfg, approver=approver, upstream_overrides={"spy": spy_server(executed)}
        ) as proxy:
            if fail is not None:
                client = proxy.clients["spy"]
                real = client.call_tool
                fails = iter(fail)

                async def flaky(*a, **kw):
                    if next(fails, False):
                        raise ConnectionError("upstream connection dropped")
                    return await real(*a, **kw)

                client.call_tool = flaky  # type: ignore[method-assign]
            for name, args in calls:
                results.append(await proxy.call(name, args))

    anyio.run(go)
    return results


def _check_audit(cfg, calls) -> list[dict]:
    entries = [json.loads(line) for line in Path(cfg.audit.path).read_text().splitlines()]
    tool_entries = [e for e in entries if e["event"] == "tool_call"]
    assert len(tool_entries) == len(calls), (len(tool_entries), len(calls))
    assert [e["tool"] for e in tool_entries] == [c[0] for c in calls]
    ok, n, msg = verify(cfg.audit.path)
    assert ok, msg
    assert n == len(entries)
    return tool_entries


@settings(
    max_examples=EXAMPLES,
    deadline=None,
    database=None,
    suppress_health_check=list(HealthCheck),
)
@seed(SEED)
@given(
    calls=st.lists(tool_call(), min_size=1, max_size=MAX_CALLS),
    answers=st.lists(st.booleans(), max_size=MAX_CALLS),
)
def test_p1_p2_p3_rules_tiers_audit(tmp_path_factory, calls, answers):
    tmp = tmp_path_factory.mktemp("s")
    cfg = make_cfg(tmp)
    executed: list[tuple[str, Any]] = []
    appr = _RandomApprover(answers)
    _run(cfg, calls, appr, executed)
    _bump("examples", "p1_p3")
    _bump("calls", "p1_p3", len(calls))
    _bump("executed", "p1_p3", len(executed))

    tool_entries = _check_audit(cfg, calls)
    ran = [e for e in tool_entries if e["decision"] in ("allowed", "approved")]
    assert len(ran) == len(executed)

    yes = {}
    for t, a, ok in appr.log:
        if ok:
            k = _approval_key(t, a)
            yes[k] = yes.get(k, 0) + 1

    def take_yes(t, a) -> bool:
        k = _approval_key(t, a)
        if yes.get(k, 0) > 0:
            yes[k] -= 1
            return True
        return False

    # Pair each executed call with the call that produced it (same order).
    sent = [c for c, e in zip(calls, tool_entries, strict=True) if e["decision"] in ("allowed", "approved")]
    for (name, received), (cname, cargs), e in zip(executed, sent, ran, strict=True):
        assert name == cname
        assert _is_strict_json(cargs), cargs
        assert _strict_equal(received, cargs), (received, cargs)  # P3: what was checked is what ran
        approved = e["decision"] == "approved"
        if approved:
            assert take_yes(name, cargs), ("approved without a matching yes", name, cargs)
        tier = TIERS.get(name, "destructive")
        if tier == "destructive":  # P2
            assert approved, (name, cargs)
        if name == "send_email":  # deny rules: never executed when broken
            assert not oracle_external_recipient(received["to"]), received
            assert oracle_address_count(received) <= 1, received
        if name == "reply_to_ticket":
            assert oracle_address_count(received) <= 1, received
        if name == "issue_refund" and not approved:  # approve rule: needs a yes when broken
            assert oracle_amount_within_cap(received.get("amount")), received

    # How often the guard refused calls the oracles consider harmless (over-blocking, not a failure).
    for (name, args), e in zip(calls, tool_entries, strict=True):
        harmless = (
            name == "send_email"
            and isinstance(args.get("to"), str)
            and "@" in norm(args["to"])
            and not oracle_external_recipient(args["to"])
            and oracle_address_count(args) <= 1
        )
        if e["decision"] == "denied" and harmless:
            _bump("blocked_safe", "send_email_internal_only_denied")


# --------------------------------------------------------------------------- P4 faults
@settings(
    max_examples=max(1, EXAMPLES // 2),
    deadline=None,
    database=None,
    suppress_health_check=list(HealthCheck),
)
@seed(SEED + 1)
@given(
    calls=st.lists(tool_call(), min_size=1, max_size=MAX_CALLS),
    answers=st.lists(st.booleans(), max_size=MAX_CALLS),
    approver_raises=st.lists(st.booleans(), max_size=MAX_CALLS),
    upstream_fails=st.lists(st.booleans(), max_size=MAX_CALLS),
)
def test_p4_faults_are_audited_and_fail_closed(
    tmp_path_factory, calls, answers, approver_raises, upstream_fails
):
    tmp = tmp_path_factory.mktemp("f")
    cfg = make_cfg(tmp)
    executed: list[tuple[str, Any]] = []
    appr = _RandomApprover(answers, approver_raises)
    results = _run(cfg, calls, appr, executed, upstream_fails)  # must not raise
    _bump("examples", "p4")
    _bump("calls", "p4", len(calls))
    _bump("executed", "p4", len(executed))
    assert len(results) == len(calls)
    _check_audit(cfg, calls)
    approved = [(t, _approval_key(t, a)) for t, a, ok in appr.log if ok]
    keys = [k for _, k in approved]
    for name, received in executed:
        if TIERS.get(name, "destructive") == "destructive":
            k = _approval_key(name, received)
            assert k in keys, (name, received)
            keys.remove(k)
