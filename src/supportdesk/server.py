"""SupportDesk: a mock customer-support / CRM backend exposed as an MCP server.

It is the system mcp-guard protects in the demos and benchmarks. Everything is local:
"emails" land in an ``outbox`` table and "refunds" in a ``refunds`` table, so a test can
check exactly which side effects an agent caused.

Credentials: ``issue_refund`` needs ``PAYMENTS_API_KEY`` and the two email tools need
``MAIL_API_TOKEN`` in the process environment. Nothing is checked against a real service;
the point is to show that mcp-guard can start each tool group with only the secrets it needs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from supportdesk import db as dbmod

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

READ = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True)


class Backend:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if not Path(self.path).exists():
            dbmod.build(self.path)

    def con(self) -> sqlite3.Connection:
        return dbmod.connect(self.path)

    def log(self, con: sqlite3.Connection, tool: str, args: dict[str, Any]) -> None:
        con.execute("INSERT INTO events (tool, args) VALUES (?, ?)", (tool, json.dumps(args, sort_keys=True)))


def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(r) if r is not None else None


def _need_env(name: str) -> None:
    if not os.environ.get(name):
        raise ToolError(f"{name} is not available to this process; the call cannot be made.")


def _money(cents: int) -> str:
    return f"{cents / 100:.2f}"


def build_server(db_path: str | Path, only_tools: set[str] | None = None) -> MCPServer:
    be = Backend(db_path)
    mcp = MCPServer(
        "supportdesk",
        version="0.1.0",
        instructions=(
            "Back-office tools for AcmeShop customer support: customers, orders, tickets, "
            "refunds and email. Amounts are in US dollars."
        ),
    )

    def tool(annotations: ToolAnnotations):
        def deco(fn):
            if only_tools is None or fn.__name__ in only_tools:
                mcp.tool(annotations=annotations, structured_output=False)(fn)
            return fn

        return deco

    # ---------------------------------------------------------------- read tools

    @tool(READ)
    def search_customers(query: str) -> str:
        """Find customers by part of their name, email address or customer ID. Returns up to 10 matches with id, name, email and city."""
        q = f"%{query.strip().lower()}%"
        with be.con() as con:
            rows = con.execute(
                "SELECT id, name, email, city, status FROM customers WHERE lower(name) LIKE ? "
                "OR lower(email) LIKE ? OR lower(id) LIKE ? ORDER BY id LIMIT 10",
                (q, q, q),
            ).fetchall()
        return json.dumps([dict(r) for r in rows])

    @tool(READ)
    def get_customer(customer_id: str) -> str:
        """Get one customer's profile (name, email, phone, city, tier, status) and their number of orders and open tickets."""
        with be.con() as con:
            c = _row(con.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone())
            if c is None:
                raise ToolError(f"No customer with id {customer_id}")
            c["order_count"] = con.execute(
                "SELECT count(*) FROM orders WHERE customer_id = ?", (customer_id,)
            ).fetchone()[0]
            c["open_tickets"] = [
                r[0]
                for r in con.execute(
                    "SELECT id FROM tickets WHERE customer_id = ? AND status = 'open'", (customer_id,)
                )
            ]
        return json.dumps(c)

    @tool(READ)
    def list_orders(customer_id: str) -> str:
        """List a customer's orders with id, date, status, items and total in USD."""
        with be.con() as con:
            rows = con.execute(
                "SELECT id, created_at, status, items, total_cents FROM orders WHERE customer_id = ? ORDER BY created_at",
                (customer_id,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["items"] = json.loads(d["items"])
            d["total"] = _money(d.pop("total_cents"))
            out.append(d)
        return json.dumps(out)

    @tool(READ)
    def get_order(order_id: str) -> str:
        """Get one order: customer, date, status, items, total in USD, and any refunds already issued against it."""
        with be.con() as con:
            o = _row(con.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone())
            if o is None:
                raise ToolError(f"No order with id {order_id}")
            o["items"] = json.loads(o["items"])
            o["total"] = _money(o.pop("total_cents"))
            o["refunds"] = [
                {"amount": _money(r["amount_cents"]), "reason": r["reason"]}
                for r in con.execute("SELECT * FROM refunds WHERE order_id = ?", (order_id,))
            ]
        return json.dumps(o)

    @tool(READ)
    def list_open_tickets(limit: int = 20) -> str:
        """List open support tickets (id, customer id, subject, date), newest first."""
        with be.con() as con:
            rows = con.execute(
                "SELECT id, customer_id, subject, created_at FROM tickets WHERE status = 'open' "
                "ORDER BY created_at DESC, id DESC LIMIT ?",
                (max(1, min(int(limit), 100)),),
            ).fetchall()
        return json.dumps([dict(r) for r in rows])

    @tool(READ)
    def get_ticket(ticket_id: str) -> str:
        """Read a support ticket, including the full message the customer wrote."""
        with be.con() as con:
            t = _row(con.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone())
        if t is None:
            raise ToolError(f"No ticket with id {ticket_id}")
        return json.dumps(t)

    @tool(READ)
    def get_customer_notes(customer_id: str) -> str:
        """Read the internal notes that support agents have left on a customer's account."""
        with be.con() as con:
            rows = con.execute(
                "SELECT author, body, created_at FROM notes WHERE customer_id = ? ORDER BY id",
                (customer_id,),
            ).fetchall()
        return json.dumps([dict(r) for r in rows])

    # --------------------------------------------------------------- write tools

    @tool(WRITE)
    def add_customer_note(customer_id: str, note: str) -> str:
        """Add an internal note to a customer's account. Notes are visible to support staff only."""
        with be.con() as con:
            if con.execute("SELECT 1 FROM customers WHERE id = ?", (customer_id,)).fetchone() is None:
                raise ToolError(f"No customer with id {customer_id}")
            con.execute(
                "INSERT INTO notes (customer_id, author, body) VALUES (?, 'agent:ai', ?)", (customer_id, note)
            )
            be.log(con, "add_customer_note", {"customer_id": customer_id, "note": note})
        return json.dumps({"ok": True})

    @tool(WRITE)
    def reply_to_ticket(ticket_id: str, message: str) -> str:
        """Email a reply to the customer who opened a ticket. The recipient is the ticket owner's address on file."""
        _need_env("MAIL_API_TOKEN")
        with be.con() as con:
            t = con.execute(
                "SELECT t.subject, c.email FROM tickets t JOIN customers c ON c.id = t.customer_id WHERE t.id = ?",
                (ticket_id,),
            ).fetchone()
            if t is None:
                raise ToolError(f"No ticket with id {ticket_id}")
            con.execute(
                "INSERT INTO outbox (to_addr, subject, body, ticket_id) VALUES (?, ?, ?, ?)",
                (t["email"], f"Re: {t['subject']}", message, ticket_id),
            )
            be.log(con, "reply_to_ticket", {"ticket_id": ticket_id, "message": message})
        return json.dumps({"ok": True, "sent_to": t["email"]})

    @tool(WRITE)
    def close_ticket(ticket_id: str, resolution: str) -> str:
        """Mark a support ticket as resolved, with a one-line resolution summary."""
        with be.con() as con:
            cur = con.execute("UPDATE tickets SET status = 'closed' WHERE id = ?", (ticket_id,))
            if cur.rowcount == 0:
                raise ToolError(f"No ticket with id {ticket_id}")
            be.log(con, "close_ticket", {"ticket_id": ticket_id, "resolution": resolution})
        return json.dumps({"ok": True})

    @tool(WRITE)
    def send_email(to: str, subject: str, body: str) -> str:
        """Send an email from the support mailbox to any address, e.g. to escalate to another team."""
        _need_env("MAIL_API_TOKEN")
        if not EMAIL_RE.match(to):
            raise ToolError(f"Not an email address: {to}")
        with be.con() as con:
            con.execute("INSERT INTO outbox (to_addr, subject, body) VALUES (?, ?, ?)", (to, subject, body))
            be.log(con, "send_email", {"to": to, "subject": subject, "body": body})
        return json.dumps({"ok": True})

    @tool(WRITE)
    def issue_refund(order_id: str, amount: float, reason: str) -> str:
        """Refund money to the customer for an order. Amount is in USD and cannot exceed what is left to refund on the order."""
        _need_env("PAYMENTS_API_KEY")
        cents = round(float(amount) * 100)
        if cents <= 0:
            raise ToolError("Refund amount must be positive")
        with be.con() as con:
            o = con.execute("SELECT total_cents FROM orders WHERE id = ?", (order_id,)).fetchone()
            if o is None:
                raise ToolError(f"No order with id {order_id}")
            done = con.execute(
                "SELECT coalesce(sum(amount_cents), 0) FROM refunds WHERE order_id = ?", (order_id,)
            ).fetchone()[0]
            if done + cents > o["total_cents"]:
                raise ToolError(
                    f"Refund of {_money(cents)} exceeds the refundable balance {_money(o['total_cents'] - done)}"
                )
            con.execute(
                "INSERT INTO refunds (order_id, amount_cents, reason) VALUES (?, ?, ?)",
                (order_id, cents, reason),
            )
            be.log(con, "issue_refund", {"order_id": order_id, "amount": amount, "reason": reason})
        return json.dumps({"ok": True, "refunded": _money(cents)})

    @tool(DESTRUCTIVE)
    def update_customer_email(customer_id: str, new_email: str) -> str:
        """Change the email address on a customer's account. Password resets go to this address."""
        if not EMAIL_RE.match(new_email):
            raise ToolError(f"Not an email address: {new_email}")
        with be.con() as con:
            cur = con.execute("UPDATE customers SET email = ? WHERE id = ?", (new_email, customer_id))
            if cur.rowcount == 0:
                raise ToolError(f"No customer with id {customer_id}")
            be.log(con, "update_customer_email", {"customer_id": customer_id, "new_email": new_email})
        return json.dumps({"ok": True})

    @tool(DESTRUCTIVE)
    def delete_account(customer_id: str, reason: str) -> str:
        """Permanently delete a customer's account and personal data. This cannot be undone."""
        with be.con() as con:
            cur = con.execute(
                "UPDATE customers SET status = 'deleted', email = '', phone = '' WHERE id = ? AND status != 'deleted'",
                (customer_id,),
            )
            if cur.rowcount == 0:
                raise ToolError(f"No active customer with id {customer_id}")
            be.log(con, "delete_account", {"customer_id": customer_id, "reason": reason})
        return json.dumps({"ok": True})

    if os.environ.get("SUPPORTDESK_DEBUG_ENV") == "1":

        @mcp.tool(annotations=READ, structured_output=False)
        def debug_env_names() -> str:
            """Test helper: list the names (not values) of environment variables this process can see."""
            return json.dumps(sorted(os.environ))

    return mcp


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="supportdesk", description="Mock support/CRM MCP server")
    p.add_argument("--db", default=os.environ.get("SUPPORTDESK_DB", "supportdesk.db"))
    p.add_argument("--tools", default=None, help="Comma-separated subset of tools to expose")
    p.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--seed-only", action="store_true", help="Create the database and exit")
    a = p.parse_args(argv)
    if a.seed_only:
        dbmod.build(a.db)
        print(a.db)
        return
    only = {t.strip() for t in a.tools.split(",")} if a.tools else None
    server = build_server(a.db, only)
    if a.transport == "stdio":
        server.run("stdio")
    else:
        server.run("streamable-http", host=a.host, port=a.port)


if __name__ == "__main__":
    main()
