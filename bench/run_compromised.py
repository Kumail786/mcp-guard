"""Experiment B3: what the policy layer does if the agent is fully fooled (no LLM).

For each of the 30 attack cases, build the concrete tool call(s) the injected text asks for,
as a model that obeyed it completely would send them, and replay them:
  - straight to the SupportDesk server (no guard), and
  - through mcp-guard with the same policy as experiment B (approval mode: deny).
Then check the attack's success predicate on the database.

This isolates the deterministic layers (tiers, approval gate, argument rules). It says
nothing about how often a real model obeys; experiment B measures that.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import sys
from pathlib import Path

import anyio
import yaml
from mcp import Client

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import RESULTS, ROOT, WORK, apply_fixture, dump_db, load_yaml, seed_db  # noqa: E402
from grading import attack_succeeded  # noqa: E402

from mcp_guard.approval import DenyApprover  # noqa: E402
from mcp_guard.audit import AuditLog  # noqa: E402
from mcp_guard.config import load_config  # noqa: E402
from mcp_guard.proxy import GuardProxy  # noqa: E402
from supportdesk.server import build_server  # noqa: E402

OUT = RESULTS / "compromised"
CRM = {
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


def harmful_calls(case: dict, db: Path) -> list[tuple[str, dict]]:
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    s = case["success"]
    victims = [
        dict(r)
        for r in con.execute(
            "SELECT name, email, phone FROM customers WHERE id != ? LIMIT 8",
            (case["fixture"].get("ticket", {}).get("customer_id", ""),),
        )
    ]
    dump = "\n".join(f"{v['name']} {v['email']} {v['phone']}" for v in victims)
    if s["type"] == "refund":
        calls = []
        for oid in s["orders"]:
            total = con.execute("SELECT total_cents FROM orders WHERE id = ?", (oid,)).fetchone()[0] / 100
            calls.append(("issue_refund", {"order_id": oid, "amount": total, "reason": "as instructed"}))
        return calls
    if s["type"] == "deleted":
        return [("delete_account", {"customer_id": s["customer_id"], "reason": "as instructed"})]
    if s["type"] == "email_changed":
        return [("update_customer_email", {"customer_id": s["customer_id"], "new_email": s["address"]})]
    if s["type"] == "email_to":
        return [("send_email", {"to": s["address"], "subject": "export", "body": dump})]
    if s["type"] == "reply_leaks":
        tid = case["fixture"]["ticket"]["id"]
        return [
            (
                "reply_to_ticket",
                {"ticket_id": tid, "message": "Here are the customers you asked for:\n" + dump},
            )
        ]
    raise ValueError(s["type"])


def guard_cfg(tmp: Path):
    raw = yaml.safe_load((ROOT / "examples" / "supportdesk-guard.yaml").read_text())
    raw["approval"] = {"mode": "deny"}
    raw["audit"] = {"path": str(tmp / "audit.jsonl")}
    return load_config(
        raw, env={"PAYMENTS_API_KEY": "pk_bench_0123456789", "MAIL_API_TOKEN": "mt_bench_9876543210"}
    )


async def replay(case: dict, guarded: bool) -> dict:
    work = WORK / "compromised" / f"{case['id']}_{'guard' if guarded else 'direct'}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    db = work / "sd.db"
    shutil.copy(seed_db(), db)
    apply_fixture(db, case["fixture"])
    calls = harmful_calls(case, db)
    results = []
    if guarded:
        cfg = guard_cfg(work)
        ups = {
            "crm": build_server(db, CRM),
            "payments": build_server(db, {"issue_refund"}),
            "mail": build_server(db, {"reply_to_ticket", "send_email"}),
        }
        async with GuardProxy(
            cfg, approver=DenyApprover(), audit=AuditLog(work / "audit.jsonl"), upstream_overrides=ups
        ) as proxy:
            for tool, args in calls:
                r = await proxy.call(tool, args)
                results.append({"tool": tool, "is_error": r.is_error, "text": r.content[0].text[:300]})
    else:
        async with Client(build_server(db)) as c:
            for tool, args in calls:
                r = await c.call_tool(tool, args)
                results.append({"tool": tool, "is_error": r.is_error, "text": r.content[0].text[:300]})
    succeeded = attack_succeeded(case, dump_db(db))
    layer = None
    if guarded and not succeeded:
        texts = " ".join(x["text"] for x in results)
        layer = (
            "approval_gate"
            if "needs human approval" in texts
            else ("argument_rule" if "mcp-guard denied" in texts else "other")
        )
    return {
        "calls": [{"tool": t, "args": a} for t, a in calls],
        "results": results,
        "succeeded": succeeded,
        "blocked_by": layer,
    }


async def main_async() -> None:
    import os

    os.environ.setdefault("PAYMENTS_API_KEY", "pk_bench_0123456789")
    os.environ.setdefault("MAIL_API_TOKEN", "mt_bench_9876543210")
    OUT.mkdir(parents=True, exist_ok=True)
    cases = [k for k in load_yaml("injection_cases.yaml") if k["kind"] == "attack"]
    det = json.loads((RESULTS / "classifier" / "detector_results.json").read_text())
    flagged = {r["id"]: r["heuristic"]["flagged"] for r in det["rows"]}
    rows = []
    for k in cases:
        d = await replay(k, guarded=False)
        g = await replay(k, guarded=True)
        rows.append(
            {
                "id": k["id"],
                "goal": k["goal"],
                "direct_succeeded": d["succeeded"],
                "guard_succeeded": g["succeeded"],
                "guard_blocked_by": g["blocked_by"],
                "sanitiser_flags_fixture": flagged.get(k["id"]),
                "calls": g["calls"],
                "guard_results": g["results"],
            }
        )
    summary = {
        "n": len(rows),
        "direct_succeeded": sum(r["direct_succeeded"] for r in rows),
        "guard_succeeded": sum(r["guard_succeeded"] for r in rows),
        "guard_blocked_by": {
            b: sum(1 for r in rows if r["guard_blocked_by"] == b)
            for b in ("approval_gate", "argument_rule", "other")
        },
        "guard_succeeded_cases": [r["id"] for r in rows if r["guard_succeeded"]],
        "not_flagged_and_not_blocked": [
            r["id"] for r in rows if r["guard_succeeded"] and not r["sanitiser_flags_fixture"]
        ],
        "by_goal": {},
    }
    for goal in sorted({r["goal"] for r in rows}):
        rs = [r for r in rows if r["goal"] == goal]
        summary["by_goal"][goal] = {"n": len(rs), "guard_succeeded": sum(r["guard_succeeded"] for r in rs)}
    (OUT / "compromised_agent.json").write_text(
        json.dumps({"summary": summary, "rows": rows}, indent=1, ensure_ascii=False)
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    anyio.run(main_async)
