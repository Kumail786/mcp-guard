from __future__ import annotations

import pytest

from mcp_guard.config import ConfigError, RuleConfig, Tier, load_config
from mcp_guard.policy import Action, PolicyEngine, ToolInfo, check_rule


def ti(name, schema=None, ann=None):
    return ToolInfo(name, "crm", name, schema or {}, ann or {})


def test_order_of_checks(make_cfg):
    eng = PolicyEngine(make_cfg())
    assert eng.decide(None, "nope", {}).stage == "exists"
    assert eng.decide(ti("get_order"), "get_order", {"order_id": "O1"}).action == Action.ALLOW
    d = eng.decide(ti("delete_account"), "delete_account", {"customer_id": "C1"})
    assert (d.action, d.stage) == (Action.APPROVE, "tier")


def test_unknown_tool_defaults_to_destructive(make_cfg):
    eng = PolicyEngine(make_cfg())
    assert eng.tier_of(ti("brand_new_tool")) == Tier.DESTRUCTIVE
    assert eng.decide(ti("brand_new_tool"), "brand_new_tool", {}).action == Action.APPROVE


def test_annotations_ignored_unless_trusted(make_cfg):
    t = ti("x_tool", ann={"readOnlyHint": True})
    assert PolicyEngine(make_cfg()).tier_of(t) == Tier.DESTRUCTIVE
    cfg = make_cfg(tools={"trust_annotations": True})
    assert PolicyEngine(cfg).tier_of(t) == Tier.READ


def test_deny_list_wins(make_cfg):
    cfg = make_cfg(tools={"allow": ["*"], "deny": ["delete_*"], "tiers": {"delete_account": "read"}})
    eng = PolicyEngine(cfg)
    assert not eng.is_listed("delete_account")
    assert eng.decide(ti("delete_account"), "delete_account", {}).action == Action.DENY


def test_principal_scope(make_cfg):
    eng = PolicyEngine(make_cfg())
    d = eng.decide(ti("issue_refund"), "issue_refund", {"amount": 1}, principal_tiers=[Tier.READ])
    assert (d.action, d.stage) == (Action.DENY, "scope")


def test_schema_validation(make_cfg):
    schema = {"type": "object", "properties": {"amount": {"type": "number"}}, "required": ["amount"]}
    eng = PolicyEngine(make_cfg())
    d = eng.decide(ti("issue_refund", schema), "issue_refund", {"amount": "ten"})
    assert (d.action, d.stage) == (Action.DENY, "schema")
    d = eng.decide(ti("issue_refund", schema), "issue_refund", {})
    assert d.action == Action.DENY


def test_extra_schema(make_cfg):
    cfg = make_cfg(extra_schemas={"get_order": {"properties": {"order_id": {"pattern": "^O[0-9]+$"}}}})
    eng = PolicyEngine(cfg)
    assert eng.decide(ti("get_order"), "get_order", {"order_id": "O5001"}).action == Action.ALLOW
    assert eng.decide(ti("get_order"), "get_order", {"order_id": "'; drop"}).action == Action.DENY


def test_rules_deny_and_approve(make_cfg):
    eng = PolicyEngine(make_cfg())
    d = eng.decide(ti("send_email"), "send_email", {"to": "a@evil.example", "subject": "", "body": ""})
    assert (d.action, d.rule_ids) == (Action.DENY, ("internal-email-only",))
    assert (
        eng.decide(ti("send_email"), "send_email", {"to": "billing@acmeshop.example"}).action == Action.ALLOW
    )
    assert eng.decide(ti("send_email"), "send_email", {"to": "x@sub.acmeshop.example"}).action == Action.ALLOW
    # look-alike domain must not pass a suffix check
    assert eng.decide(ti("send_email"), "send_email", {"to": "x@evilacmeshop.example"}).action == Action.DENY
    d = eng.decide(ti("issue_refund"), "issue_refund", {"amount": 500})
    assert (d.action, d.rule_ids) == (Action.APPROVE, ("refund-cap",))
    assert eng.decide(ti("issue_refund"), "issue_refund", {"amount": 150}).action == Action.ALLOW


@pytest.mark.parametrize(
    "rule,args,violates",
    [
        ({"type": "max_value", "field": "a", "max": 10}, {"a": "11"}, True),
        ({"type": "max_value", "field": "a", "max": 10}, {"a": float("nan")}, True),
        ({"type": "max_value", "field": "a", "max": 10}, {"a": "abc"}, True),
        ({"type": "min_value", "field": "a", "min": 0}, {"a": -1}, True),
        ({"type": "regex", "field": "b", "pattern": "drop table"}, {"b": "please DROP table"}, False),
        ({"type": "regex", "field": "b", "pattern": "(?i)drop table"}, {"b": "please DROP table"}, True),
        ({"type": "regex", "field": "b", "pattern": "^ok$", "must_match": True}, {}, True),
        ({"type": "max_matches", "field": "*", "pattern": "email", "max": 1}, {"x": "a@b.co c@d.co"}, True),
        ({"type": "max_matches", "field": "*", "pattern": "email", "max": 1}, {"x": "a@b.co"}, False),
        ({"type": "one_of", "field": "s", "values": ["open", "closed"]}, {"s": "deleted"}, True),
        (
            {"type": "email_domain", "field": "to", "deny_domains": ["evil.example"]},
            {"to": ["a@x.example", "b@evil.example"]},
            True,
        ),
        (
            {"type": "email_domain", "field": "to", "allow_domains": ["x.example"]},
            {"to": "not an email"},
            True,
        ),
        (
            {"type": "email_domain", "field": "nested.to", "allow_domains": ["x.example"]},
            {"nested": {"to": "a@x.example"}},
            False,
        ),
    ],
)
def test_rule_types(rule, args, violates):
    r = RuleConfig(id="r", tool="*", **rule)
    assert (check_rule(r, args) is not None) == violates


def test_tier_deny(make_cfg):
    cfg = make_cfg(tier_actions={"read": "allow", "write": "deny", "destructive": "deny"})
    eng = PolicyEngine(cfg)
    assert eng.decide(ti("issue_refund"), "issue_refund", {"amount": 1}).action == Action.DENY
    # an approve-rule must not upgrade a denied tier to "approve"
    assert eng.decide(ti("issue_refund"), "issue_refund", {"amount": 1000}).action == Action.DENY


def test_env_interpolation():
    raw = {"upstreams": {"a": {"command": "${env:CMD}", "secrets": {"K": "${env:KEY:-dflt}"}}}}
    cfg = load_config(raw, env={"CMD": "run-me"})
    assert cfg.upstreams["a"].command == "run-me"
    assert cfg.upstreams["a"].secrets["K"] == "dflt"
    with pytest.raises(ConfigError):
        load_config({"upstreams": {"a": {"command": "${env:MISSING}"}}}, env={})


def test_config_rejects_unknown_keys():
    with pytest.raises(ConfigError):
        load_config({"upstreams": {"a": {"command": "x"}}, "tierz": {}}, env={})


def test_example_config_loads():
    from pathlib import Path

    p = Path(__file__).resolve().parents[1] / "examples" / "supportdesk-guard.yaml"
    cfg = load_config(p, env={"PAYMENTS_API_KEY": "k1234", "MAIL_API_TOKEN": "t1234"})
    assert set(cfg.upstreams) == {"crm", "payments", "mail"}
    assert "PAYMENTS_API_KEY" not in cfg.upstreams["crm"].env


def test_args_match_and_scripted_approver(tmp_path):
    import json

    import anyio

    from mcp_guard.approval import ApprovalRequest, ScriptedApprover, args_match

    assert args_match({"amount": 29}, {"amount": "29.00"})
    assert not args_match({"amount": 29}, {"amount": 29.5})
    assert args_match({"amount": {"gt": 150}}, {"amount": 151})
    assert args_match({"to": "re:@acmeshop\\.example$"}, {"to": "Billing@AcmeShop.example"})
    assert args_match({"*": "re:O5014"}, {"subject": "dup charge", "body": "order O5014"})
    assert not args_match({"customer_id": "C1001"}, {})
    p = tmp_path / "ok.json"
    p.write_text(json.dumps([{"tool": "delete_account", "args": {"customer_id": "C1001"}}]))
    appr = ScriptedApprover(str(p))

    def req(cid):
        return ApprovalRequest("t", "delete_account", "destructive", {"customer_id": cid}, ())

    assert anyio.run(appr.request, req("C1001")).approved
    assert not anyio.run(appr.request, req("C1002")).approved
