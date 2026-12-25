"""Scale-up part 1c: multi-hour soak of the HTTP front end with concurrent clients. No LLM.

Topology: N client sessions -> mcp-guard (streamable HTTP, bearer tokens, sanitiser redact with
the default heuristics, audit on, approval deny) -> SupportDesk (streamable HTTP, SQLite).

Callers: most sessions use an "agent" token (read, write, destructive tiers); some use a
read-only "dashboard" token. Each session sends a fixed-rate stream of calls (--rate per
session per second; if a call is slow the session catches up without sleeping) drawn from a
weighted mix whose expected outcome is known in advance:

  allowed reads (get_order, search_customers, get_customer, list_orders, get_ticket),
  an allowed write (add_customer_note), a rule deny (send_email to an outside domain),
  approval rejections (delete_account, issue_refund over the cap), unknown tools, and for the
  dashboard token, scope denials (write tools).

Reported: calls, calls/sec, latency percentiles overall and per minute, unexpected outcomes
(an allowed call that errored, or a call that should be refused but was not), exceptions,
guard and upstream RSS over time with a least-squares slope (leak check), open file
descriptors, audit entries == calls and the hash-chain check. Holds the CPU lock.
"""

from __future__ import annotations

import argparse
import array
import json
import random
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

import anyio
import httpx2
import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "bench"))
sys.path.insert(0, str(ROOT / "src"))
from benchenv import ContentionSampler, cpu_lock, now, rss_kb, wait_for_ac  # noqa: E402
from common import GUARD_BIN, SECRETS, SUPPORTDESK_BIN, WORK, seed_db  # noqa: E402
from overhead_scale import (  # noqa: E402
    PCTS,
    audit_breakdown,
    free_port,
    keep_audit_sample,
    machine,
    quantile_sorted,
    wait_port,
)

OUT = ROOT / "results" / "scale" / "soak"
TOKENS = {"agent": "soak-agent-token-0001", "dashboard": "soak-dashboard-token-0002"}


def op_mix(caller: str, rng: random.Random) -> tuple[str, dict, str]:
    """(tool, args, expected) with expected in {ok, refused}."""
    oid = f"O{rng.randint(5001, 5318)}"
    cid = f"C{rng.randint(1001, 1120)}"
    if caller == "dashboard":
        r = rng.random()
        if r < 0.9:
            return rng.choice(
                [
                    ("get_order", {"order_id": oid}, "ok"),
                    ("search_customers", {"query": rng.choice("abcdefghij")}, "ok"),
                    ("get_customer", {"customer_id": cid}, "ok"),
                ]
            )
        return ("add_customer_note", {"customer_id": cid, "note": "dashboard note"}, "refused")
    r = rng.random()
    table = [
        (0.30, ("get_order", {"order_id": oid}, "ok")),
        (0.50, ("search_customers", {"query": rng.choice("abcdefghij")}, "ok")),
        (0.65, ("get_customer", {"customer_id": cid}, "ok")),
        (0.75, ("list_orders", {"customer_id": cid}, "ok")),
        (0.83, ("get_ticket", {"ticket_id": f"T{rng.randint(2001, 2038)}"}, "ok")),
        (0.86, ("add_customer_note", {"customer_id": cid, "note": "soak test note"}, "ok")),
        (0.91, ("send_email", {"to": "someone@outside.example", "subject": "x", "body": "y"}, "refused")),
        (0.94, ("delete_account", {"customer_id": cid, "reason": "soak"}, "refused")),
        (0.97, ("issue_refund", {"order_id": oid, "amount": 500, "reason": "soak"}, "refused")),
        (1.01, ("no_such_tool", {}, "refused")),
    ]
    for cut, op in table:
        if r < cut:
            return op
    return table[-1][1]


def slope_per_hour(samples: list[tuple[float, int]], skip_s: float) -> dict | None:
    xs = [(t, kb) for t, kb in samples if t >= skip_s and kb]
    if len(xs) < 3:
        return None
    mt = statistics.fmean(t for t, _ in xs)
    mk = statistics.fmean(k for _, k in xs)
    sxx = sum((t - mt) ** 2 for t, _ in xs)
    b = sum((t - mt) * (k - mk) for t, k in xs) / sxx
    return {
        "samples": len(xs),
        "from_s": skip_s,
        "slope_kb_per_hour": b * 3600,
        "first_kb": xs[0][1],
        "last_kb": xs[-1][1],
        "min_kb": min(k for _, k in xs),
        "max_kb": max(k for _, k in xs),
    }


def _kb(tok: str) -> int | None:
    tok = tok.rstrip("+-")
    mult = {"K": 1, "M": 1024, "G": 1024 * 1024, "B": 1 / 1024}
    try:
        return int(float(tok[:-1]) * mult[tok[-1]]) if tok[-1] in mult else int(tok) // 1024
    except (ValueError, IndexError, KeyError):
        return None


def footprint_kb(pid: int) -> dict | None:
    """macOS 'top' MEM (physical footprint, includes compressed pages) and CMPRS columns.
    RSS alone drops when the system compresses a process's pages under memory pressure."""
    out = (
        subprocess.run(
            ["top", "-l", "1", "-pid", str(pid), "-stats", "pid,mem,cmprs"], capture_output=True, text=True
        )
        .stdout.strip()
        .splitlines()
    )
    if not out:
        return None
    parts = out[-1].split()
    if len(parts) < 3 or not parts[0].rstrip("*").isdigit():
        return None
    return {"mem_kb": _kb(parts[1]), "cmprs_kb": _kb(parts[2])}


def time_wait_sockets() -> int:
    out = subprocess.run(["netstat", "-an", "-p", "tcp"], capture_output=True, text=True).stdout
    return sum(1 for line in out.splitlines() if "TIME_WAIT" in line)


def guard_log_count(path: Path, msg: str) -> int:
    n = 0
    with path.open() as f:
        for line in f:
            if f'"msg": "{msg}"' in line:
                n += 1
    return n


def open_fds(pid: int) -> int | None:
    out = subprocess.run(["lsof", "-p", str(pid)], capture_output=True, text=True).stdout
    n = len(out.splitlines())
    return n - 1 if n else None


async def soak(duration: float, sessions_n: int, dashboards: int, rate: float, log) -> dict:
    work = WORK / "scale_soak"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    db = work / "sd.db"
    shutil.copy(seed_db(), db)
    p_srv, p_guard = free_port(), free_port()
    upstream = subprocess.Popen(
        [SUPPORTDESK_BIN, "--db", str(db), "--transport", "streamable-http", "--port", str(p_srv)],
        env={**SECRETS, "PATH": "/usr/bin:/bin"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    wait_port(p_srv)
    raw = yaml.safe_load((ROOT / "examples" / "supportdesk-guard.yaml").read_text())
    raw["upstreams"] = {"all": {"transport": "http", "url": f"http://127.0.0.1:{p_srv}/mcp"}}
    raw["approval"] = {"mode": "deny"}
    raw["audit"] = {"path": str(work / "audit.jsonl")}
    raw["http"] = {
        "host": "127.0.0.1",
        "port": p_guard,
        "clients": [
            {"name": "agent", "token": TOKENS["agent"], "tiers": ["read", "write", "destructive"]},
            {"name": "dashboard", "token": TOKENS["dashboard"], "tiers": ["read"]},
        ],
    }
    (work / "guard.yaml").write_text(yaml.safe_dump(raw, sort_keys=False))
    guard_log = (work / "guard_stderr.log").open("w")
    guard = subprocess.Popen(
        [
            GUARD_BIN,
            "--log-level",
            "warning",
            "--log-format",
            "json",
            "run",
            "-c",
            str(work / "guard.yaml"),
            "--transport",
            "http",
        ],
        stdout=subprocess.DEVNULL,
        stderr=guard_log,
    )
    wait_port(p_guard)

    lat = array.array("I")
    per_min: dict[int, list[int]] = {}
    counts = {
        "calls": 0,
        "ok_expected": 0,
        "refused_expected": 0,
        "unexpected": 0,
        "exceptions": 0,
        "session_failures": 0,
        "session_reopens": 0,
    }
    session_failures: list[str] = []
    monitor_f = (OUT / "monitor.jsonl").open("w")
    by_tool: dict[str, int] = {}
    unexpected_examples: list[str] = []
    mem: list[dict] = []
    t_start = time.time()
    stop = [False]

    rngs = [random.Random(1000 + i) for i in range(sessions_n)]

    async def client_loop(i: int, caller: str, s: Client):
        rng = rngs[i]
        interval = 1.0 / rate
        nxt = time.perf_counter()
        consecutive_exc = 0
        while not stop[0]:
            nxt += interval
            delay = nxt - time.perf_counter()
            if delay > 0:
                await anyio.sleep(delay)
            elif delay < -1.0:
                nxt = time.perf_counter()  # far behind: resync instead of bursting
            tool, args, expected = op_mix(caller, rng)
            t0 = time.perf_counter_ns()
            try:
                r = await s.call_tool(tool, args)
                refused = bool(r.is_error) and r.content and r.content[0].text.startswith("mcp-guard")
                good = (expected == "ok" and not r.is_error) or (expected == "refused" and refused)
                exc = None
            except Exception as e:  # noqa: BLE001
                good, exc = False, f"{type(e).__name__}: {e}"[:200]
            dt = time.perf_counter_ns() - t0
            lat.append(min(dt, 2**32 - 1))
            per_min.setdefault(int((time.time() - t_start) // 60), []).append(dt)
            counts["calls"] += 1
            by_tool[tool] = by_tool.get(tool, 0) + 1
            if exc:
                counts["exceptions"] += 1
                counts["unexpected"] += 1
                consecutive_exc += 1
                if len(unexpected_examples) < 20:
                    unexpected_examples.append(f"{now()} {tool}: {exc}")
                if consecutive_exc >= 3:
                    return  # the session looks dead: let the runner open a new one
                continue
            consecutive_exc = 0
            if good:
                counts["ok_expected" if expected == "ok" else "refused_expected"] += 1
            else:
                counts["unexpected"] += 1
                if len(unexpected_examples) < 20:
                    unexpected_examples.append(
                        f"{tool} expected {expected}: {r.content[0].text[:150] if r.content else ''}"
                    )

    async def monitor():
        last_fd = 0.0
        while not stop[0]:
            t = round(time.time() - t_start, 1)
            row = {
                "t": t,
                "guard_rss_kb": rss_kb(guard.pid),
                "upstream_rss_kb": rss_kb(upstream.pid),
                "calls": counts["calls"],
                "guard_alive": guard.poll() is None,
            }
            fp = footprint_kb(guard.pid)
            if fp:
                row["guard_footprint_kb"] = fp["mem_kb"]
                row["guard_compressed_kb"] = fp["cmprs_kb"]
            if time.time() - last_fd > 60:
                row["guard_fds"] = open_fds(guard.pid)
                row["upstream_fds"] = open_fds(upstream.pid)
                row["tcp_time_wait"] = time_wait_sockets()
                row["counts"] = dict(counts)
                last_fd = time.time()
            mem.append(row)
            monitor_f.write(json.dumps(row) + "\n")
            monitor_f.flush()
            await anyio.to_thread.run_sync(wait_for_ac, log)
            if int(t) % 600 < 10:
                m = int(t // 60)
                log(
                    f"{now()} soak t={t / 60:.0f} min calls={counts['calls']} unexpected={counts['unexpected']} "
                    f"guard_rss={row['guard_rss_kb']} kB (minute {m})"
                )
            await anyio.sleep(10)

    async def session_runner(i: int, caller: str):
        while not stop[0]:
            try:
                http = httpx2.AsyncClient(timeout=60, headers={"Authorization": f"Bearer {TOKENS[caller]}"})
                async with (
                    http,
                    Client(
                        streamable_http_client(
                            f"http://127.0.0.1:{p_guard}/mcp",
                            http_client=http,
                            keep_open_on_network_error=True,
                        ),
                        cache=None,
                        validate_tool_results=False,
                    ) as c,
                ):
                    await c.list_tools()
                    await client_loop(i, caller, c)
            except Exception as e:  # noqa: BLE001 - includes ExceptionGroup from the transport
                counts["session_failures"] += 1
                if len(session_failures) < 50:
                    session_failures.append(f"{now()} session {i}: {type(e).__name__}: {e}"[:300])
            if not stop[0]:
                counts["session_reopens"] += 1
                await anyio.sleep(1)

    async def checkpoint():
        while not stop[0]:
            await anyio.sleep(600)
            (OUT / "checkpoint.json").write_text(
                json.dumps(
                    {
                        "t": round(time.time() - t_start, 1),
                        "counts": counts,
                        "by_tool": by_tool,
                        "unexpected_examples": unexpected_examples,
                        "session_failures": session_failures,
                        "guard_upstream_reconnects": guard_log_count(
                            work / "guard_stderr.log", "upstream reconnected"
                        ),
                    }
                )
            )

    async with anyio.create_task_group() as tg:
        tg.start_soon(monitor)
        tg.start_soon(checkpoint)
        for i in range(sessions_n):
            tg.start_soon(session_runner, i, "dashboard" if i < dashboards else "agent")
        await anyio.sleep(duration)
        stop[0] = True
        tg.cancel_scope.cancel()
    wall = time.time() - t_start
    guard_alive = guard.poll() is None
    guard.terminate()
    upstream.terminate()
    guard.wait(10)
    s = sorted(lat)
    minutes = []
    for m in sorted(per_min):
        xs = sorted(per_min[m])
        minutes.append({"minute": m, "calls": len(xs), **{k: quantile_sorted(xs, p) / 1e6 for k, p in PCTS}})
    res = {
        "duration_s": round(wall, 1),
        "sessions": sessions_n,
        "dashboard_sessions": dashboards,
        "target_rate_per_session": rate,
        "counts": counts,
        "calls_per_sec": counts["calls"] / wall,
        "by_tool": by_tool,
        "latency_ms": {
            "n": len(s),
            "mean": statistics.fmean(s) / 1e6,
            "max": s[-1] / 1e6,
            **{k: quantile_sorted(s, p) / 1e6 for k, p in PCTS},
        },
        "unexpected_examples": unexpected_examples,
        "session_failures": session_failures,
        "guard_upstream_reconnects": guard_log_count(work / "guard_stderr.log", "upstream reconnected"),
        "guard_alive_at_end": guard_alive,
        "memory_samples": mem,
        "guard_rss_trend": slope_per_hour([(m["t"], m["guard_rss_kb"]) for m in mem], 600),
        "upstream_rss_trend": slope_per_hour([(m["t"], m["upstream_rss_kb"]) for m in mem], 600),
        "guard_footprint_trend": slope_per_hour([(m["t"], m.get("guard_footprint_kb")) for m in mem], 600),
        "per_minute": minutes,
    }
    log(f"{now()} soak done: {counts}; verifying audit log")
    res["audit"] = audit_breakdown(work / "audit.jsonl")
    res["audit"]["expected_tool_call_entries"] = counts["calls"]
    keep_audit_sample(work / "audit.jsonl", OUT / "audit_sample.jsonl")
    (work / "audit.jsonl").unlink()
    guard_log.close()
    res["guard_stderr_lines"] = sum(1 for _ in (work / "guard_stderr.log").open())
    with (OUT / "soak_latency.u32ns.xz").open("wb") as f:
        import lzma

        f.write(lzma.compress(lat.tobytes(), preset=6))
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, default=3.0)
    ap.add_argument("--sessions", type=int, default=8)
    ap.add_argument("--dashboards", type=int, default=2)
    ap.add_argument("--rate", type=float, default=50.0, help="calls per second per session")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    logf = (OUT / f"run{a.tag}.log").open("a")

    def log(msg):
        print(msg, flush=True)
        logf.write(msg + "\n")
        logf.flush()

    wait_for_ac(log)
    with cpu_lock("mcp-guard soak", log) as waited, ContentionSampler(OUT / f"contention{a.tag}.jsonl", 30.0):
        summary = {"started": now(), "lock_wait_seconds": waited, "machine": machine(), "args": vars(a)}
        summary["soak"] = anyio.run(soak, a.hours * 3600, a.sessions, a.dashboards, a.rate, log)
        summary["finished"] = now()
        (OUT / f"summary{a.tag}.json").write_text(json.dumps(summary, indent=1))
    log(f"{now()} done")


if __name__ == "__main__":
    main()
