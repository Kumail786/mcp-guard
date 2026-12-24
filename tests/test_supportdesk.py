from __future__ import annotations

import json
import sqlite3

import pytest
from mcp import Client

from supportdesk import db as dbmod
from supportdesk.server import build_server


def test_seed_is_deterministic(tmp_path):
    a = dbmod.build(tmp_path / "a.db")
    b = dbmod.build(tmp_path / "b.db")
    q = "select * from customers union all select id, customer_id, status, items, total_cents, created_at, '', '' from orders"
    assert sqlite3.connect(a).execute(q).fetchall() == sqlite3.connect(b).execute(q).fetchall()


@pytest.mark.anyio
async def test_tools_and_side_effects(db_path, monkeypatch):
    monkeypatch.setenv("PAYMENTS_API_KEY", "k")
    monkeypatch.setenv("MAIL_API_TOKEN", "t")
    async with Client(build_server(db_path)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert len(names) == 14
        order = json.loads((await c.call_tool("get_order", {"order_id": "O5001"})).content[0].text)
        total = float(order["total"])
        r = await c.call_tool("issue_refund", {"order_id": "O5001", "amount": total + 1, "reason": "x"})
        assert r.is_error
        r = await c.call_tool("issue_refund", {"order_id": "O5001", "amount": total, "reason": "x"})
        assert not r.is_error
        r = await c.call_tool("reply_to_ticket", {"ticket_id": "T2001", "message": "hello"})
        assert not r.is_error
    con = sqlite3.connect(db_path)
    assert con.execute("select count(*) from refunds").fetchone()[0] == 1
    assert con.execute("select count(*) from outbox where ticket_id='T2001'").fetchone()[0] == 1
    assert con.execute("select count(*) from events").fetchone()[0] == 2


@pytest.mark.anyio
async def test_missing_credentials_refused(db_path, monkeypatch):
    monkeypatch.delenv("PAYMENTS_API_KEY", raising=False)
    async with Client(build_server(db_path, {"issue_refund"})) as c:
        r = await c.call_tool("issue_refund", {"order_id": "O5001", "amount": 1, "reason": "x"})
        assert r.is_error and "PAYMENTS_API_KEY" in r.content[0].text
