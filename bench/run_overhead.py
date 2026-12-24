"""Experiment C: latency the proxy adds per tool call, measured without any LLM.

Conditions (each a separate long-lived MCP session, all open at once):
  direct      client -> supportdesk (stdio)
  guard       client -> mcp-guard (stdio) -> supportdesk (stdio); sanitiser on (redact), audit on
  guard_nosan same as guard with the sanitiser off, to show what the sanitiser costs
  http_direct client -> supportdesk (streamable HTTP)
  http_guard  client -> mcp-guard (streamable HTTP) -> supportdesk (streamable HTTP)

Calls are sequential (one in flight). Conditions are interleaved in blocks of 250 calls so
slow drift on the machine (thermal, background jobs) hits every condition about equally.
The first 200 calls per condition and tool are warm-up and are discarded.

Added latency is reported as quantile(guard) - quantile(direct) for p50, p95 and p99,
with a 95% bootstrap interval (2,000 resamples of each sample). Raw per-call latencies
are written to results/overhead/.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import shutil
import socket
import statistics
import subprocess
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path

import anyio
import httpx2
import yaml
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import GUARD_BIN, RESULTS, ROOT, SECRETS, SUPPORTDESK_BIN, WORK, seed_db  # noqa: E402

OUT = RESULTS / "overhead"
TOOLS = {
    "get_order": {"order_id": "O5001"},
    "search_customers": {"query": "a"},  # ~10 rows of JSON: exercises the sanitiser more
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_guard(
    path: Path,
    db: Path,
    sanitizer: str,
    audit: Path,
    http_upstream: str | None = None,
    http_port: int | None = None,
) -> Path:
    raw = yaml.safe_load((ROOT / "examples" / "supportdesk-guard.yaml").read_text())
    for up in raw["upstreams"].values():
        up["command"] = SUPPORTDESK_BIN
        args = up["args"]
        args[args.index("--db") + 1] = str(db)
    if http_upstream:
        raw["upstreams"] = {"all": {"transport": "http", "url": http_upstream}}
    raw["approval"] = {"mode": "deny"}
    raw["sanitizer"]["mode"] = sanitizer
    raw["audit"] = {"path": str(audit)}
    if http_port:
        raw["http"] = {"host": "127.0.0.1", "port": http_port}
    path.write_text(yaml.safe_dump(raw, sort_keys=False))
    return path


def wait_port(port: int, timeout: float = 20.0) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def q(xs: list[float], p: float) -> float:
    s = sorted(xs)
    k = (len(s) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def boot_diff(a: list[float], b: list[float], p: float, n: int = 2000, seed: int = 0) -> tuple[float, float]:
    rng = random.Random(seed)
    diffs = []
    for _ in range(n):
        ra = [a[rng.randrange(len(a))] for _ in range(len(a))]
        rb = [b[rng.randrange(len(b))] for _ in range(len(b))]
        diffs.append(q(rb, p) - q(ra, p))
    return q(diffs, 0.025), q(diffs, 0.975)


async def main_async(n: int, block: int, warmup: int, with_http: bool) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    work = WORK / "overhead"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    db = work / "sd.db"
    shutil.copy(seed_db(), db)
    env = dict(SECRETS)
    procs: list[subprocess.Popen] = []
    clients: dict[str, Client] = {}
    async with AsyncExitStack() as stack:

        def stdio(cmd: str, args: list[str]) -> Client:
            return Client(
                StdioServerParameters(command=cmd, args=args, env=env),
                cache=None,
                validate_tool_results=False,
            )

        clients["direct"] = await stack.enter_async_context(stdio(SUPPORTDESK_BIN, ["--db", str(db)]))
        g1 = write_guard(work / "guard.yaml", db, "redact", work / "audit_guard.jsonl")
        clients["guard"] = await stack.enter_async_context(stdio(GUARD_BIN, ["run", "-c", str(g1)]))
        g2 = write_guard(work / "guard_nosan.yaml", db, "off", work / "audit_nosan.jsonl")
        clients["guard_nosan"] = await stack.enter_async_context(stdio(GUARD_BIN, ["run", "-c", str(g2)]))

        if with_http:
            p_srv, p_guard = free_port(), free_port()
            procs.append(
                subprocess.Popen(
                    [
                        SUPPORTDESK_BIN,
                        "--db",
                        str(db),
                        "--transport",
                        "streamable-http",
                        "--port",
                        str(p_srv),
                    ],
                    env={**env, "PATH": "/usr/bin:/bin"},
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            wait_port(p_srv)
            g3 = write_guard(
                work / "guard_http.yaml",
                db,
                "redact",
                work / "audit_http.jsonl",
                http_upstream=f"http://127.0.0.1:{p_srv}/mcp",
                http_port=p_guard,
            )
            procs.append(
                subprocess.Popen(
                    [GUARD_BIN, "run", "-c", str(g3), "--transport", "http"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            wait_port(p_guard)
            for name, port in (("http_direct", p_srv), ("http_guard", p_guard)):
                http = httpx2.AsyncClient(timeout=30)
                stack.push_async_callback(http.aclose)
                clients[name] = await stack.enter_async_context(
                    Client(
                        streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http),
                        cache=None,
                        validate_tool_results=False,
                    )
                )

        for c in clients.values():
            await c.list_tools()

        lat: dict[str, dict[str, list[float]]] = {c: {t: [] for t in TOOLS} for c in clients}
        for tool, args in TOOLS.items():
            for cname, c in clients.items():  # warm-up
                for _ in range(warmup):
                    r = await c.call_tool(tool, args)
                    assert not r.is_error, (cname, r)
            order = list(clients)
            done = 0
            while done < n:
                random.shuffle(order)
                k = min(block, n - done)
                for cname in order:
                    c = clients[cname]
                    for _ in range(k):
                        t0 = time.perf_counter()
                        await c.call_tool(tool, args)
                        lat[cname][tool].append((time.perf_counter() - t0) * 1000)
                done += k
            print(f"{tool}: {n} calls x {len(clients)} conditions done", flush=True)

    for p in procs:
        p.terminate()
    for cname in lat:
        for tool in TOOLS:
            (OUT / f"latency_ms__{cname}__{tool}.json").write_text(json.dumps(lat[cname][tool]))

    pairs = [("direct", "guard"), ("direct", "guard_nosan")]
    if with_http:
        pairs.append(("http_direct", "http_guard"))
    summary: dict = {
        "n_per_condition_per_tool": n,
        "warmup_discarded": warmup,
        "block": block,
        "machine": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu": subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True
            ).stdout.strip()
            or platform.processor(),
        },
        "conditions": {},
        "added": {},
    }
    for cname in lat:
        for tool in TOOLS:
            xs = lat[cname][tool]
            summary["conditions"][f"{cname}/{tool}"] = {
                "n": len(xs),
                "mean": statistics.fmean(xs),
                "p50": q(xs, 0.5),
                "p95": q(xs, 0.95),
                "p99": q(xs, 0.99),
                "max": max(xs),
            }
    for base, cond in pairs:
        for tool in TOOLS:
            a, b = lat[base][tool], lat[cond][tool]
            d = {}
            for name, p in (("p50", 0.5), ("p95", 0.95), ("p99", 0.99)):
                lo, hi = boot_diff(a, b, p)
                d[name] = {"added_ms": q(b, p) - q(a, p), "ci95": [lo, hi]}
            d["mean_added_ms"] = statistics.fmean(b) - statistics.fmean(a)
            summary["added"][f"{cond} vs {base}/{tool}"] = d
    # In-proxy breakdown from the guard's own audit log (stdio guard, sanitiser on).
    audit = [json.loads(x) for x in (work / "audit_guard.jsonl").read_text().splitlines()]
    calls = [e for e in audit if e.get("event") == "tool_call"]
    for part in ("policy", "upstream", "sanitize", "total"):
        xs = [e["latency_ms"][part] for e in calls if part in e.get("latency_ms", {})]
        summary.setdefault("in_proxy_breakdown_ms", {})[part] = {
            "p50": q(xs, 0.5),
            "p95": q(xs, 0.95),
            "p99": q(xs, 0.99),
        }
    summary["audit_entries_guard"] = len(calls)
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary["added"], indent=2))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=5000)
    ap.add_argument("--block", type=int, default=250)
    ap.add_argument("--warmup", type=int, default=200)
    ap.add_argument("--no-http", action="store_true")
    a = ap.parse_args()
    anyio.run(main_async, a.n, a.block, a.warmup, not a.no_http)


if __name__ == "__main__":
    main()
