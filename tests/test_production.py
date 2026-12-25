"""Production features added in 0.2.0: config errors, simulator, dry-run proxy, logging, version."""

from __future__ import annotations

import json
import logging
import tomllib
from pathlib import Path

import anyio
import pytest

from mcp_guard import __version__
from mcp_guard.cli import config_warnings, main
from mcp_guard.config import ConfigError, load_config
from mcp_guard.logs import JsonFormatter, setup_logging
from mcp_guard.proxy import GuardProxy

ROOT = Path(__file__).resolve().parents[1]


def test_version_matches_pyproject():
    assert __version__ == tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


@pytest.mark.parametrize(
    "raw,needle",
    [
        (
            {"upstreams": {"a": {"command": "x"}}, "approvl": {}},
            "approvl: unknown key (did you mean 'approval'?)",
        ),
        ({"upstreams": {"a": {"comand": "x"}}}, "upstreams.a.comand: unknown key (did you mean 'command'?)"),
        (
            {
                "upstreams": {"a": {"command": "x"}},
                "rules": [{"id": "r", "tool": "t", "type": "max_value", "field": "f"}],
            },
            "rules[0]: max_value rule needs 'max'",
        ),
        (
            {
                "upstreams": {"a": {"command": "x"}},
                "rules": [{"id": "r", "tool": "t", "type": "regex", "field": "f", "pattern": "(["}],
            },
            "not a valid regular expression",
        ),
        (
            {
                "upstreams": {"a": {"command": "x"}},
                "rules": [{"id": "r", "tool": "t", "type": "email_domain", "field": "to"}],
            },
            "needs allow_domains or deny_domains",
        ),
        ({"upstreams": {"a": {"command": "x"}}, "approval": {"mode": "script"}}, "needs 'script_path'"),
        (
            {"upstreams": {"a": {"command": "x"}}, "http": {"clients": [{"name": "a", "token": "short"}]}},
            "at least 16",
        ),
        ({"upstreams": {"a": {"command": "x"}}, "sanitizer": {"heuristics": "v9"}}, "sanitizer.heuristics"),
    ],
)
def test_config_errors_are_readable(raw, needle):
    with pytest.raises(ConfigError) as e:
        load_config(raw, env={})
    assert needle in str(e.value)


def test_config_warnings(make_cfg):
    cfg = make_cfg(
        tier_actions={"read": "allow", "write": "allow", "destructive": "allow"}, approval={"mode": "auto"}
    )
    w = " | ".join(config_warnings(cfg))
    assert "destructive tools are allowed" in w and "'auto'" in w and "hmac_key" in w


def _write_cfg(tmp_path) -> Path:
    p = tmp_path / "guard.yaml"
    p.write_text((ROOT / "examples" / "supportdesk-guard.yaml").read_text())
    return p


def test_simulate_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PAYMENTS_API_KEY", "pk_x_123456")
    monkeypatch.setenv("MAIL_API_TOKEN", "mt_x_123456")
    calls = tmp_path / "calls.jsonl"
    calls.write_text(
        "\n".join(
            json.dumps(c)
            for c in [
                {"tool": "get_order", "args": {"order_id": "O1"}, "expect": "allow"},
                {
                    "tool": "issue_refund",
                    "args": {"order_id": "O1", "amount": 200, "reason": "r"},
                    "expect": "approve",
                },
                {
                    "tool": "send_email",
                    "args": {"to": "x@evil.com", "subject": "s", "body": "b"},
                    "expect": "deny",
                },
                {"tool": "delete_account", "args": {"customer_id": "C1", "reason": "r"}, "expect": "approve"},
                {"tool": "get_order", "args": {"order_id": "O1"}, "tiers": [], "expect": "deny"},
            ]
        )
    )
    assert main(["simulate", "-c", str(_write_cfg(tmp_path)), str(calls)]) == 0
    out = capsys.readouterr().out
    assert "5 call(s): 1 allow, 2 approve, 2 deny; 0 differ" in out
    calls.write_text(json.dumps({"tool": "delete_account", "args": {}, "expect": "allow"}))
    assert main(["simulate", "-c", str(_write_cfg(tmp_path)), str(calls), "--json"]) == 1
    assert json.loads(capsys.readouterr().out.splitlines()[0])["mismatch"] is True


def test_check_reports_config_error(tmp_path, capsys):
    p = tmp_path / "bad.yaml"
    p.write_text("upstreams: {a: {command: x}}\nsanitizer: {mode: redcat}\n")
    assert main(["check", "-c", str(p)]) == 2
    assert "sanitizer.mode" in capsys.readouterr().err
    p.write_text("upstreams: [unclosed\n")
    assert main(["check", "-c", str(p)]) == 2
    assert "not valid YAML" in capsys.readouterr().err


def test_dry_run_proxy_never_forwards(make_cfg, upstreams, db_path):
    cfg = make_cfg()

    async def run():
        async with GuardProxy(cfg, upstream_overrides=upstreams, dry_run=True) as p:
            r = await p.call("get_order", {"order_id": "O5001"})
            assert "would be allowed" in r.content[0].text
            r = await p.call("delete_account", {"customer_id": "C1001", "reason": "x"})
            assert r.is_error  # approval mode deny still applies in dry run

    anyio.run(run)
    entries = [json.loads(x) for x in Path(cfg.audit.path).read_text().splitlines()]
    assert all(e.get("dry_run") for e in entries if e["event"] == "tool_call")
    import sqlite3

    assert sqlite3.connect(db_path).execute("SELECT count(*) FROM events").fetchone()[0] == 0


def test_json_logging(capsys):
    setup_logging("info", "json")
    logging.getLogger("mcp_guard.test").info("hello", extra={"tool": "x", "n": 3})
    line = capsys.readouterr().err.strip().splitlines()[-1]
    d = json.loads(line)
    assert d["msg"] == "hello" and d["tool"] == "x" and d["n"] == 3 and d["level"] == "info"
    assert isinstance(JsonFormatter().format(logging.makeLogRecord({"msg": "m"})), str)
    setup_logging("warning", "text")


def test_compose_policy_loads():
    cfg = load_config(
        ROOT / "deploy" / "guard.compose.yaml",
        env={"MCP_GUARD_TOKEN_AGENT": "0123456789abcdef0123", "MCP_GUARD_AUDIT_KEY": ""},
    )
    assert cfg.http.host == "0.0.0.0" and cfg.http.clients and cfg.sanitizer.heuristics == "v2"
