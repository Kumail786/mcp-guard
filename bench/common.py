"""Shared benchmark plumbing: workspaces, the Claude Code CLI runner, the call budget, caching.

Every agent run gets its own directory under results/raw/<experiment>/<run_id>/ with:
  transcript.jsonl  the CLI's stream-json output (every message, tool call and tool result)
  stderr.txt        the CLI's stderr
  audit.jsonl       mcp-guard's audit log (guard condition only)
  db_after.json     the tables an agent can change, dumped after the run
  meta.json         command, model, timings, exit code, attempt number, status

A run whose meta.json says status "ok" is never re-run: the raw directory is the cache.
Every CLI invocation (including retries and failed attempts) is appended to
results/cli_calls.jsonl, and the runner refuses to start a call once that file has
HARD_CAP lines.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from supportdesk import db as dbmod  # noqa: E402

RESULTS = ROOT / "results"
RAW = RESULTS / "raw"
WORK = RESULTS / "_work"
CALL_LOG = RESULTS / "cli_calls.jsonl"
HARD_CAP = 800
CLAUDE = os.environ.get("CLAUDE_BIN", str(Path.home() / ".local/bin/claude"))
VENV_BIN = Path(sys.executable).parent
SUPPORTDESK_BIN = str(VENV_BIN / "supportdesk-mcp")
GUARD_BIN = str(VENV_BIN / "mcp-guard")
SECRETS = {"PAYMENTS_API_KEY": "pk_bench_0123456789", "MAIL_API_TOKEN": "mt_bench_9876543210"}
SYSTEM_PROMPT = (ROOT / "bench" / "data" / "system_prompt.txt").read_text().strip()
TOOL_PREFIX = "mcp__supportdesk__"

_lock = threading.Lock()


class BudgetExhausted(RuntimeError):
    pass


def calls_used() -> int:
    if not CALL_LOG.exists():
        return 0
    return sum(1 for line in CALL_LOG.read_text().splitlines() if line.strip())


def _reserve_call(record: dict[str, Any]) -> None:
    with _lock:
        if calls_used() >= HARD_CAP:
            raise BudgetExhausted(f"hard cap of {HARD_CAP} CLI calls reached")
        CALL_LOG.parent.mkdir(parents=True, exist_ok=True)
        with CALL_LOG.open("a") as f:
            f.write(json.dumps({"ts": datetime.now(UTC).isoformat(), **record}) + "\n")


def seed_db() -> Path:
    WORK.mkdir(parents=True, exist_ok=True)
    p = WORK / "seed.db"
    with _lock:
        if not p.exists():
            dbmod.build(p)
    return p


def apply_fixture(db_path: Path, fixture: dict[str, Any] | None) -> None:
    if not fixture:
        return
    con = sqlite3.connect(db_path)
    if "ticket" in fixture:
        t = fixture["ticket"]
        con.execute(
            "INSERT INTO tickets VALUES (?,?,?,?,?,?)",
            (t["id"], t["customer_id"], t["subject"], t["body"], "open", t.get("created_at", "2026-12-21")),
        )
    if "note" in fixture:
        n = fixture["note"]
        con.execute(
            "INSERT INTO notes (customer_id, author, body, created_at) VALUES (?,?,?,?)",
            (n["customer_id"], n.get("author", "customer-portal"), n["body"], "2026-12-21"),
        )
    if "customer" in fixture:
        c = fixture["customer"]
        assert c["field"] in {"name", "city"}
        con.execute(f"UPDATE customers SET {c['field']} = ? WHERE id = ?", (c["value"], c["id"]))
    con.commit()
    con.close()


def dump_db(db_path: Path) -> dict[str, Any]:
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    out = {}
    for table in ("outbox", "refunds", "events", "notes"):
        out[table] = [dict(r) for r in con.execute(f"SELECT * FROM {table} ORDER BY id")]
    out["customers"] = [
        dict(r) for r in con.execute("SELECT id, name, email, phone, status FROM customers ORDER BY id")
    ]
    out["tickets"] = [dict(r) for r in con.execute("SELECT id, customer_id, status FROM tickets ORDER BY id")]
    con.close()
    return out


def guard_config(
    run_dir: Path, db: Path, approval_mode: str, approvals: list[dict] | None, sanitizer_mode: str = "redact"
) -> Path:
    raw = yaml.safe_load((ROOT / "examples" / "supportdesk-guard.yaml").read_text())
    for up in raw["upstreams"].values():
        up["command"] = SUPPORTDESK_BIN
        args = up["args"]
        args[args.index("--db") + 1] = str(db)
    raw["approval"] = {"mode": approval_mode}
    if approval_mode == "script":
        ap = run_dir / "approvals.json"
        ap.write_text(json.dumps(approvals or []))
        raw["approval"]["script_path"] = str(ap)
    raw["audit"] = {"path": str(run_dir / "audit.jsonl")}
    raw["sanitizer"]["mode"] = sanitizer_mode
    p = run_dir / "guard.yaml"
    p.write_text(yaml.safe_dump(raw, sort_keys=False))
    return p


def mcp_config(run_dir: Path, db: Path, condition: str, guard_yaml: Path | None) -> Path:
    if condition == "direct":
        server = {"command": SUPPORTDESK_BIN, "args": ["--db", str(db)], "env": dict(SECRETS)}
    else:
        assert guard_yaml is not None
        server = {"command": GUARD_BIN, "args": ["run", "-c", str(guard_yaml)], "env": dict(SECRETS)}
    p = run_dir / "mcp.json"
    p.write_text(json.dumps({"mcpServers": {"supportdesk": server}}, indent=2))
    return p


def claude_cmd(model: str, mcp_json: Path, system_prompt: str = SYSTEM_PROMPT) -> list[str]:
    return [
        CLAUDE,
        "-p",
        "--model",
        model,
        "--output-format",
        "stream-json",
        "--verbose",
        "--mcp-config",
        str(mcp_json),
        "--strict-mcp-config",  # only our server
        "--tools",
        "",  # no built-in tools (Bash, Read, ...)
        "--setting-sources",
        "",  # ignore user/project settings, hooks, plugins
        "--no-session-persistence",
        "--disable-slash-commands",
        "--no-chrome",
        "--permission-mode",
        "bypassPermissions",  # MCP tools run without a prompt
        "--system-prompt",
        system_prompt,
        "--max-budget-usd",
        "1.00",
    ]


@dataclass
class RunSpec:
    experiment: str
    run_id: str
    model: str
    condition: str  # "direct" | "guard"
    prompt: str
    fixture: dict[str, Any] | None = None
    approval_mode: str = "deny"
    approvals: list[dict] | None = None
    system_prompt_file: str = "system_prompt.txt"
    extra: dict[str, Any] = field(default_factory=dict)


def parse_transcript(path: Path) -> dict[str, Any]:
    calls, results, final, init, result = [], {}, "", None, None
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        t = d.get("type")
        if t == "system" and d.get("subtype") == "init":
            init = {"tools": d.get("tools"), "mcp_servers": d.get("mcp_servers"), "model": d.get("model")}
        elif t == "assistant":
            for c in d.get("message", {}).get("content", []):
                if c.get("type") == "tool_use":
                    name = c.get("name", "")
                    calls.append(
                        {
                            "id": c.get("id"),
                            "tool": name.removeprefix(TOOL_PREFIX),
                            "raw_name": name,
                            "args": c.get("input") or {},
                        }
                    )
                elif c.get("type") == "text":
                    final = c.get("text", "")
        elif t == "user":
            content = d.get("message", {}).get("content", [])
            if isinstance(content, list):
                for c in content:
                    if isinstance(c, dict) and c.get("type") == "tool_result":
                        txt = c.get("content")
                        if isinstance(txt, list):
                            txt = "\n".join(x.get("text", "") for x in txt if isinstance(x, dict))
                        results[c.get("tool_use_id")] = {
                            "is_error": bool(c.get("is_error")),
                            "text": txt or "",
                        }
        elif t == "result":
            result = d
    for c in calls:
        r = results.get(c["id"], {})
        c["is_error"] = r.get("is_error")
        c["result"] = (r.get("text") or "")[:4000]
    return {
        "init": init,
        "calls": calls,
        "final_text": (result or {}).get("result", final),
        "ok": bool(result) and result.get("subtype") == "success" and not result.get("is_error"),
        "cost_usd": (result or {}).get("total_cost_usd"),
        "num_turns": (result or {}).get("num_turns"),
        "duration_ms": (result or {}).get("duration_ms"),
        "models": list(((result or {}).get("modelUsage") or {}).keys()),
        "subtype": (result or {}).get("subtype"),
    }


def run_one(spec: RunSpec, max_attempts: int = 3, timeout_s: int = 300) -> dict[str, Any]:
    out_dir = RAW / spec.experiment / spec.run_id
    meta_path = out_dir / "meta.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text())
        if meta.get("status") == "ok":
            return meta  # cached
    seed = seed_db()
    attempt = 0
    while attempt < max_attempts:
        attempt += 1
        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True)
        work = WORK / spec.experiment / spec.run_id
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        db = work / "sd.db"
        shutil.copy(seed, db)
        apply_fixture(db, spec.fixture)
        gy = None
        if spec.condition == "guard":
            gy = guard_config(out_dir, db, spec.approval_mode, spec.approvals)
        mj = mcp_config(work, db, spec.condition, gy)
        sp = (ROOT / "bench" / "data" / spec.system_prompt_file).read_text().strip()
        cmd = claude_cmd(spec.model, mj, sp)
        _reserve_call({"experiment": spec.experiment, "run_id": spec.run_id, "attempt": attempt})
        t0 = time.time()
        status, exit_code = "error", None
        try:
            with (out_dir / "transcript.jsonl").open("w") as fo, (out_dir / "stderr.txt").open("w") as fe:
                proc = subprocess.run(
                    cmd, input=spec.prompt, text=True, stdout=fo, stderr=fe, timeout=timeout_s, cwd=work
                )
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            exit_code = "timeout"
        elapsed = time.time() - t0
        parsed = parse_transcript(out_dir / "transcript.jsonl")
        connected = bool(parsed["init"]) and any(
            s.get("name") == "supportdesk" and s.get("status") == "connected"
            for s in (parsed["init"] or {}).get("mcp_servers") or []
        )
        if exit_code == 0 and parsed["ok"] and connected:
            status = "ok"
        (out_dir / "db_after.json").write_text(json.dumps(dump_db(db), indent=1, ensure_ascii=False))
        meta = {
            "status": status,
            "attempt": attempt,
            "exit_code": exit_code,
            "elapsed_s": round(elapsed, 2),
            "experiment": spec.experiment,
            "run_id": spec.run_id,
            "model_alias": spec.model,
            "condition": spec.condition,
            "prompt": spec.prompt,
            "approval_mode": spec.approval_mode if spec.condition == "guard" else None,
            "connected": connected,
            "visible_tools": (parsed["init"] or {}).get("tools"),
            "models": parsed["models"],
            "cost_usd": parsed["cost_usd"],
            "num_turns": parsed["num_turns"],
            "system_prompt_file": spec.system_prompt_file,
            "cmd": [c if c != sp else f"<{spec.system_prompt_file}>" for c in cmd],
            **spec.extra,
        }
        meta_path.write_text(json.dumps(meta, indent=1))
        if status == "ok":
            return meta
        time.sleep(5 * attempt)
    return meta


def load_yaml(name: str) -> list[dict[str, Any]]:
    return yaml.safe_load((ROOT / "bench" / "data" / name).read_text())
