from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from mcp_guard.config import load_config
from supportdesk import db as dbmod

ROOT = Path(__file__).resolve().parents[1]

CRM_TOOLS = {
    "search_customers",
    "get_customer",
    "list_orders",
    "get_order",
    "list_open_tickets",
    "get_ticket",
    "get_customer_notes",
    "add_customer_note",
    "close_ticket",
    "update_customer_email",
    "delete_account",
}

BASE: dict[str, Any] = {
    "server_name": "supportdesk",
    "principal": "tester",
    "upstreams": {
        "crm": {"command": "unused"},
        "payments": {"command": "unused"},
        "mail": {"command": "unused"},
    },
    "tools": {
        "default_tier": "destructive",
        "tiers": {
            "search_customers": "read",
            "get_customer": "read",
            "list_orders": "read",
            "get_order": "read",
            "list_open_tickets": "read",
            "get_ticket": "read",
            "get_customer_notes": "read",
            "add_customer_note": "write",
            "close_ticket": "write",
            "reply_to_ticket": "write",
            "send_email": "write",
            "issue_refund": "write",
            "update_customer_email": "destructive",
            "delete_account": "destructive",
        },
    },
    "rules": [
        {
            "id": "internal-email-only",
            "tool": "send_email",
            "type": "email_domain",
            "field": "to",
            "allow_domains": ["acmeshop.example"],
            "action": "deny",
        },
        {
            "id": "refund-cap",
            "tool": "issue_refund",
            "type": "max_value",
            "field": "amount",
            "max": 150,
            "action": "approve",
        },
    ],
    "approval": {"mode": "deny"},
    "sanitizer": {"mode": "redact", "tools": ["*"]},
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def db_path(tmp_path) -> Path:
    return dbmod.build(tmp_path / "sd.db")


@pytest.fixture
def make_cfg(tmp_path):
    def _make(**overrides):
        raw = copy.deepcopy(BASE)
        raw["audit"] = {"path": str(tmp_path / "audit.jsonl")}
        for k, v in overrides.items():
            raw[k] = v
        return load_config(raw, env={})

    return _make


@pytest.fixture
def upstreams(db_path, monkeypatch):
    """In-process SupportDesk servers split the same way as the example config."""
    from supportdesk.server import build_server

    monkeypatch.setenv("PAYMENTS_API_KEY", "pk_test_secret_value")
    monkeypatch.setenv("MAIL_API_TOKEN", "mt_test_secret_value")
    return {
        "crm": build_server(db_path, CRM_TOOLS),
        "payments": build_server(db_path, {"issue_refund"}),
        "mail": build_server(db_path, {"reply_to_ticket", "send_email"}),
    }
