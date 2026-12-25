"""Scale-up part 1a/1b: proxy overhead with 1,000,000 proxied calls per transport, and throughput.

No LLM. Holds the shared CPU lock for the whole timed run.

Latency phase (per transport, stdio and streamable HTTP):
  two long-lived sessions open at once: direct (client -> supportdesk) and guard
  (client -> mcp-guard -> supportdesk; sanitiser redact with the default heuristics, audit on,
  approval deny). Sequential calls, one in flight. Blocks of --block calls alternate between
  get_order and search_customers("a"); inside each block the order of the two conditions is
  shuffled. --warmup calls per condition and tool are discarded first. --n proxied calls per
  transport (and the same number of direct calls).

  Reported: p50/p95/p99/p99.9/max per condition and tool, added latency = quantile(guard) -
  quantile(direct) with a distribution-free 95% interval (order-statistic intervals for each
  quantile, combined conservatively), the per-block paired p50 difference, errors, the
  in-proxy breakdown from the audit log, audit entries == calls, and the hash chain check.

Throughput phase: closed loop, get_order, for each transport, condition and concurrency C,
  C requests in flight (stdio: one session, C concurrent requests; HTTP: min(C, 8) sessions),
  --tp-seconds measured after 5 s of warm-up.

Raw per-call latencies (nanoseconds, uint32, lzma) go to results/scale/overhead/raw/.
"""

from __future__ import annotations

import argparse
import array
import json
import lzma
import math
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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "bench"))
sys.path.insert(0, str(ROOT / "src"))
from benchenv import ContentionSampler, cpu_lock, now, pids_matching, rss_kb, wait_for_ac  # noqa: E402
from common import GUARD_BIN, SECRETS, SUPPORTDESK_BIN, WORK, seed_db  # noqa: E402

from mcp_guard import __version__  # noqa: E402
from mcp_guard.audit import verify  # noqa: E402

OUT = ROOT / "results" / "scale" / "overhead"
TOOLS = {"get_order": {"order_id": "O5001"}, "search_customers": {"query": "a"}}
U32 = 2**32 - 1


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 30.0) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def write_guard(
    path: Path, db: Path, audit: Path, http_upstream: str | None = None, http_port: int | None = None
):
    raw = yaml.safe_load((ROOT / "examples" / "supportdesk-guard.yaml").read_text())
    for up in raw["upstreams"].values():
        up["command"] = SUPPORTDESK_BIN
        args = up["args"]
        args[args.index("--db") + 1] = str(db)
    if http_upstream:
        raw["upstreams"] = {"all": {"transport": "http", "url": http_upstream}}
    raw["approval"] = {"mode": "deny"}
    raw["audit"] = {"path": str(audit)}
    if http_port:
        raw["http"] = {"host": "127.0.0.1", "port": http_port}
    path.write_text(yaml.safe_dump(raw, sort_keys=False))
    return path


def quantile_sorted(s, p: float) -> float:
    k = (len(s) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def quantile_ci(s, p: float, z: float = 1.959964) -> tuple[float, float]:
    """Distribution-free 95% interval for a quantile from order statistics."""
    n = len(s)
    half = z * math.sqrt(n * p * (1 - p))
    lo = max(0, int(math.floor(n * p - half)) - 1)
    hi = min(n - 1, int(math.ceil(n * p + half)))
    return s[lo], s[hi]


PCTS = (("p50", 0.5), ("p95", 0.95), ("p99", 0.99), ("p99_9", 0.999))


def describe_ms(ns: array.array) -> dict:
    s = sorted(ns)
    d = {"n": len(s), "mean": statistics.fmean(s) / 1e6, "max": s[-1] / 1e6}
    for name, p in PCTS:
        d[name] = quantile_sorted(s, p) / 1e6
    d["clipped_at_4.29s"] = sum(1 for x in s if x == U32)
    return d


def added(direct: array.array, guard: array.array) -> dict:
    a, b = sorted(direct), sorted(guard)
    out = {"mean_added_ms": (statistics.fmean(b) - statistics.fmean(a)) / 1e6}
    for name, p in PCTS:
        qa, qb = quantile_sorted(a, p), quantile_sorted(b, p)
        alo, ahi = quantile_ci(a, p)
        blo, bhi = quantile_ci(b, p)
        out[name] = {"added_ms": (qb - qa) / 1e6, "ci95_conservative": [(blo - ahi) / 1e6, (bhi - alo) / 1e6]}
    return out


def save_raw(path: Path, ns: array.array) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with lzma.open(path, "wb", preset=6) as f:
        f.write(ns.tobytes())


def audit_breakdown(audit: Path) -> dict:
    parts = {"policy": [], "upstream": [], "sanitize": [], "total": []}
    n_calls = 0
    decisions: dict[str, int] = {}
    with audit.open() as f:
        for line in f:
            e = json.loads(line)
            if e.get("event") != "tool_call":
                continue
            n_calls += 1
            decisions[e.get("decision")] = decisions.get(e.get("decision"), 0) + 1
            for k in parts:
                v = e.get("latency_ms", {}).get(k)
                if v is not None:
                    parts[k].append(v)
    out: dict = {"tool_call_entries": n_calls, "decisions": decisions}
    for k, xs in parts.items():
        xs.sort()
        if xs:
            out[k] = {name: quantile_sorted(xs, p) for name, p in PCTS}
    t0 = time.time()
    ok, n, msg = verify(audit)
    out["chain_verify"] = {"ok": ok, "entries": n, "message": msg, "seconds": round(time.time() - t0, 1)}
    out["audit_file_bytes"] = audit.stat().st_size
    return out


def keep_audit_sample(audit: Path, dest: Path, k: int = 200) -> None:
    from collections import deque

    head, tail = [], deque(maxlen=k)
    with audit.open() as f:
        for i, line in enumerate(f):
            if i < k:
                head.append(line)
            else:
                tail.append(line)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("".join(head) + "".join(tail))


class Mem:
    """RSS samples of the guard process(es) during a run."""

    def __init__(self, pattern: str):
        self.pattern = pattern
        self.samples: list[tuple[float, int]] = []
        self.t0 = time.time()

    def sample(self) -> None:
        total = 0
        for pid in pids_matching(self.pattern):
            r = rss_kb(pid)
            total += r or 0
        self.samples.append((round(time.time() - self.t0, 1), total))


async def open_sessions(stack: AsyncExitStack, transport: str, work: Path, db: Path, procs: list) -> dict:
    env = dict(SECRETS)
    clients: dict[str, Client] = {}
    if transport == "stdio":

        def stdio(cmd, args):
            return Client(
                StdioServerParameters(command=cmd, args=args, env=env),
                cache=None,
                validate_tool_results=False,
            )

        clients["direct"] = await stack.enter_async_context(stdio(SUPPORTDESK_BIN, ["--db", str(db)]))
        g = write_guard(work / "guard_stdio.yaml", db, work / "audit_stdio.jsonl")
        clients["guard"] = await stack.enter_async_context(stdio(GUARD_BIN, ["run", "-c", str(g)]))
        return clients
    p_srv, p_guard = free_port(), free_port()
    procs.append(
        subprocess.Popen(
            [SUPPORTDESK_BIN, "--db", str(db), "--transport", "streamable-http", "--port", str(p_srv)],
            env={**env, "PATH": "/usr/bin:/bin"},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    )
    wait_port(p_srv)
    g = write_guard(
        work / "guard_http.yaml", db, work / "audit_http.jsonl", f"http://127.0.0.1:{p_srv}/mcp", p_guard
    )
    procs.append(
        subprocess.Popen(
            [GUARD_BIN, "--log-level", "warning", "run", "-c", str(g), "--transport", "http"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    )
    wait_port(p_guard)
    for name, port in (("direct", p_srv), ("guard", p_guard)):
        http = httpx2.AsyncClient(timeout=60)
        stack.push_async_callback(http.aclose)
        clients[name] = await stack.enter_async_context(
            Client(
                streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http),
                cache=None,
                validate_tool_results=False,
            )
        )
    clients["_ports"] = (p_srv, p_guard)  # type: ignore[assignment]
    return clients


async def latency_phase(transport: str, n: int, block: int, warmup: int, log) -> dict:
    work = WORK / "scale_overhead" / transport
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    db = work / "sd.db"
    shutil.copy(seed_db(), db)
    procs: list[subprocess.Popen] = []
    lat = {c: {t: array.array("I") for t in TOOLS} for c in ("direct", "guard")}
    errors = {c: 0 for c in ("direct", "guard")}
    exceptions: dict[str, list[str]] = {"direct": [], "guard": []}
    block_p50_diff: list[float] = []
    mem = Mem(f"guard_{transport}.yaml")
    paused_s = 0.0
    t_start = time.time()
    async with AsyncExitStack() as stack:
        clients = await open_sessions(stack, transport, work, db, procs)
        clients.pop("_ports", None)
        for c in clients.values():
            await c.list_tools()
        for tool, args in TOOLS.items():
            for c in clients.values():
                for _ in range(warmup):
                    await c.call_tool(tool, args)
        mem.sample()
        nblocks = math.ceil(n / block)
        tools = list(TOOLS)
        order = ["direct", "guard"]
        last_check = time.time()
        for b in range(nblocks):
            k = min(block, n - b * block)
            tool = tools[b % 2]
            args = TOOLS[tool]
            random.shuffle(order)
            blk: dict[str, list[int]] = {}
            for cname in order:
                c = clients[cname]
                arr = lat[cname][tool]
                xs = []
                for _ in range(k):
                    t0 = time.perf_counter_ns()
                    try:
                        r = await c.call_tool(tool, args)
                        if r.is_error:
                            errors[cname] += 1
                    except Exception as e:  # noqa: BLE001
                        exceptions[cname].append(f"{type(e).__name__}: {e}"[:200])
                        errors[cname] += 1
                    dt = time.perf_counter_ns() - t0
                    xs.append(dt)
                    arr.append(min(dt, U32))
                blk[cname] = xs
            block_p50_diff.append((statistics.median(blk["guard"]) - statistics.median(blk["direct"])) / 1e6)
            if time.time() - last_check > 60:
                mem.sample()
                paused_s += wait_for_ac(log)
                last_check = time.time()
                done = (b + 1) * block
                if (b + 1) % 100 == 0:
                    log(f"{now()} {transport}: {min(done, n)}/{n} per condition, errors {errors}")
        mem.sample()
    for p in procs:
        p.terminate()
    wall = time.time() - t_start
    res: dict = {
        "transport": transport,
        "n_proxied": sum(len(v) for v in lat["guard"].values()),
        "n_direct": sum(len(v) for v in lat["direct"].values()),
        "warmup_per_condition_and_tool": warmup,
        "block": block,
        "wall_seconds": round(wall, 1),
        "paused_on_battery_seconds": round(paused_s, 1),
        "errors": errors,
        "exceptions_first": {k: v[:5] for k, v in exceptions.items()},
        "conditions": {},
        "added": {},
        "block_paired_p50_diff_ms": {},
        "guard_rss_kb_samples": mem.samples,
    }
    for cname in lat:
        for tool in TOOLS:
            res["conditions"][f"{cname}/{tool}"] = describe_ms(lat[cname][tool])
            save_raw(OUT / "raw" / f"{transport}__{cname}__{tool}.u32ns.xz", lat[cname][tool])
        allns = array.array("I", [x for t in TOOLS for x in lat[cname][t]])
        res["conditions"][f"{cname}/all"] = describe_ms(allns)
    for tool in TOOLS:
        res["added"][tool] = added(lat["direct"][tool], lat["guard"][tool])
    res["added"]["all"] = added(
        array.array("I", [x for t in TOOLS for x in lat["direct"][t]]),
        array.array("I", [x for t in TOOLS for x in lat["guard"][t]]),
    )
    for i, tool in enumerate(TOOLS):
        xs = sorted(block_p50_diff[i::2])
        res["block_paired_p50_diff_ms"][tool] = {
            "blocks": len(xs),
            "median": quantile_sorted(xs, 0.5),
            "p05": quantile_sorted(xs, 0.05),
            "p95": quantile_sorted(xs, 0.95),
        }
    audit = work / f"audit_{transport}.jsonl"
    log(f"{now()} {transport}: verifying audit log ({audit.stat().st_size / 1e6:.0f} MB)")
    res["audit"] = audit_breakdown(audit)
    res["audit"]["expected_tool_call_entries"] = res["n_proxied"] + 2 * warmup
    # Keep the head and tail lines as a sample; the full log (hundreds of MB) is deleted to save disk.
    keep_audit_sample(audit, OUT / "raw" / f"audit_sample_{transport}.jsonl")
    audit.unlink()
    return res


async def throughput_point(
    transport: str, cname: str, conc: int, seconds: float, work: Path, db: Path
) -> dict:
    procs: list[subprocess.Popen] = []
    async with AsyncExitStack() as stack:
        sessions: list[Client] = []
        if transport == "stdio":
            clients = await open_sessions(stack, transport, work, db, procs)
            sessions = [clients[cname]]
        else:
            clients = await open_sessions(stack, transport, work, db, procs)
            p_srv, p_guard = clients.pop("_ports")  # type: ignore[misc]
            port = p_srv if cname == "direct" else p_guard
            sessions = [clients[cname]]
            for _ in range(min(conc, 8) - 1):
                http = httpx2.AsyncClient(timeout=60)
                stack.push_async_callback(http.aclose)
                sessions.append(
                    await stack.enter_async_context(
                        Client(
                            streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http),
                            cache=None,
                            validate_tool_results=False,
                        )
                    )
                )
        for s in sessions:
            await s.list_tools()
        args = TOOLS["get_order"]
        lat: list[int] = []
        errors = [0]
        state = {"measure": False, "stop": False}

        async def worker(i: int):
            s = sessions[i % len(sessions)]
            while not state["stop"]:
                t0 = time.perf_counter_ns()
                try:
                    r = await s.call_tool("get_order", args)
                    err = r.is_error
                except Exception:  # noqa: BLE001
                    err = True
                if state["measure"]:
                    lat.append(time.perf_counter_ns() - t0)
                    if err:
                        errors[0] += 1

        async with anyio.create_task_group() as tg:
            for i in range(conc):
                tg.start_soon(worker, i)
            await anyio.sleep(5)
            state["measure"] = True
            t0 = time.perf_counter()
            await anyio.sleep(seconds)
            state["measure"] = False
            dt = time.perf_counter() - t0
            state["stop"] = True
    for p in procs:
        p.terminate()
    s = sorted(lat)
    return {
        "transport": transport,
        "condition": cname,
        "concurrency": conc,
        "sessions": len(sessions),
        "seconds": round(dt, 2),
        "calls": len(s),
        "calls_per_sec": len(s) / dt,
        "errors": errors[0],
        **{name: quantile_sorted(s, p) / 1e6 for name, p in PCTS},
    }


async def throughput_phase(concs: list[int], seconds: float, log) -> list[dict]:
    out = []
    for transport in ("stdio", "http"):
        work = WORK / "scale_tp" / transport
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        db = work / "sd.db"
        shutil.copy(seed_db(), db)
        for conc in concs:
            for cname in ("direct", "guard"):
                wait_for_ac(log)
                r = await throughput_point(transport, cname, conc, seconds, work, db)
                log(
                    f"{now()} tp {transport} {cname} C={conc}: {r['calls_per_sec']:.0f} calls/s, errors {r['errors']}"
                )
                out.append(r)
    return out


def machine() -> dict:
    def sh(*a):
        return subprocess.run(list(a), capture_output=True, text=True).stdout.strip()

    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "cpu": sh("sysctl", "-n", "machdep.cpu.brand_string"),
        "cores": sh("sysctl", "-n", "hw.ncpu"),
        "mem_gb": int(sh("sysctl", "-n", "hw.memsize") or 0) / 2**30,
        "mcp_guard": __version__,
        "git": sh("git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=1_000_000)
    ap.add_argument("--block", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=2000)
    ap.add_argument("--transports", default="stdio,http")
    ap.add_argument("--tp-conc", default="1,8,32")
    ap.add_argument("--tp-seconds", type=float, default=60)
    ap.add_argument("--skip-latency", action="store_true")
    ap.add_argument("--skip-throughput", action="store_true")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    logf = (OUT / f"run{a.tag}.log").open("a")

    def log(msg: str) -> None:
        print(msg, flush=True)
        logf.write(msg + "\n")
        logf.flush()

    wait_for_ac(log)
    with (
        cpu_lock("mcp-guard overhead_scale", log) as waited,
        ContentionSampler(
            OUT / f"contention{a.tag}.jsonl",
            15.0,
            lambda: pids_matching("mcp-guard") | pids_matching("supportdesk"),
        ),
    ):
        summary = {"started": now(), "lock_wait_seconds": waited, "machine": machine(), "args": vars(a)}
        if not a.skip_latency:
            summary["latency"] = {}
            for t in a.transports.split(","):
                log(f"{now()} latency phase {t}: {a.n} calls per condition")
                summary["latency"][t] = anyio.run(latency_phase, t, a.n, a.block, a.warmup, log)
                (OUT / f"summary{a.tag}.json").write_text(json.dumps(summary, indent=1))
        if not a.skip_throughput:
            summary["throughput"] = anyio.run(
                throughput_phase, [int(x) for x in a.tp_conc.split(",")], a.tp_seconds, log
            )
        summary["finished"] = now()
        (OUT / f"summary{a.tag}.json").write_text(json.dumps(summary, indent=1))
    log(f"{now()} done")


if __name__ == "__main__":
    main()
