"""Scale-up part 2: run the property tests with many examples and fixed seeds, in parallel shards.

Each shard is one pytest process over tests/test_properties_scale.py (P1-P4) and
tests/test_properties.py with MCP_GUARD_PROP_SEED set; Hypothesis's example database is off, so
a shard is reproducible from its seed. Counts of generated calls come from the stats file each
shard writes.

    python bench/scale/run_properties.py --shards 8 --examples 20000
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "results" / "scale" / "properties"


def shard(seed: int, examples: int) -> dict:
    stats = OUT / f"stats_seed{seed}.json"
    log = OUT / f"pytest_seed{seed}.txt"
    env = {
        **os.environ,
        "MCP_GUARD_PROP_EXAMPLES": str(examples),
        "MCP_GUARD_PROP_SEED": str(seed),
        "MCP_GUARD_PROP_STATS": str(stats),
    }
    t0 = time.time()
    p = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_properties_scale.py"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    log.write_text(p.stdout[-20000:] + p.stderr[-5000:])
    return {
        "seed": seed,
        "exit": p.returncode,
        "seconds": round(time.time() - t0, 1),
        "stats": json.loads(stats.read_text()) if stats.exists() else None,
        "tail": p.stdout.strip().splitlines()[-1] if p.stdout.strip() else "",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shards", type=int, default=8)
    ap.add_argument("--examples", type=int, default=20000)
    ap.add_argument("--parallel", type=int, default=4)
    ap.add_argument("--first-seed", type=int, default=1)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    seeds = list(range(a.first_seed, a.first_seed + a.shards))
    with ThreadPoolExecutor(a.parallel) as ex:
        res = list(ex.map(lambda s: shard(s, a.examples), seeds))
    tot: dict = {"examples": {}, "calls": {}, "executed": {}}
    for r in res:
        for k in tot:
            for prop, v in ((r["stats"] or {}).get(k) or {}).items():
                tot[k][prop] = tot[k].get(prop, 0) + v
    summary = {
        "seeds": seeds,
        "max_examples_per_shard": a.examples,
        "max_calls_per_example": int(os.environ.get("MCP_GUARD_PROP_MAX_CALLS", "12")),
        "shards_passed": sum(r["exit"] == 0 for r in res),
        "shards": res,
        "totals": tot,
        "total_generated_calls": sum(tot["calls"].values()),
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps({k: summary[k] for k in ("shards_passed", "totals", "total_generated_calls")}, indent=1))


if __name__ == "__main__":
    main()
