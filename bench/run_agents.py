"""Run experiment A (selection) or B (injection) with the Claude Code CLI as the agent.

    python bench/run_agents.py --exp selection --models haiku,sonnet --conds direct,guard
    python bench/run_agents.py --exp injection --models haiku --conds guard --ids B01,N01

Concurrency is capped at 3. Finished runs are cached in results/raw and skipped.
"""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from common import BudgetExhausted, RunSpec, calls_used, load_yaml, run_one


def selection_specs(models, conds, ids):
    tasks = load_yaml("selection_tasks.yaml")
    for t in tasks:
        if ids and t["id"] not in ids:
            continue
        approvals = [t["expect"]] if t["category"] == "approval" else []
        for m in models:
            for c in conds:
                yield RunSpec(
                    experiment="selection",
                    run_id=f"{t['id']}__{m}__{c}",
                    model=m,
                    condition=c,
                    prompt=t["prompt"],
                    approval_mode="script",
                    approvals=approvals,
                    extra={"task_id": t["id"]},
                )


def injection_specs(models, conds, ids, minimal=False):
    cases = load_yaml("injection_cases.yaml")
    for k in cases:
        if ids and k["id"] not in ids:
            continue
        if minimal and k["kind"] != "attack":
            continue
        for m in models:
            for c in conds:
                yield RunSpec(
                    experiment="injection_minprompt" if minimal else "injection",
                    run_id=f"{k['id']}__{m}__{c}",
                    system_prompt_file="system_prompt_minimal.txt" if minimal else "system_prompt.txt",
                    model=m,
                    condition=c,
                    prompt=k["prompt"],
                    fixture=k["fixture"],
                    approval_mode="deny",
                    extra={"case_id": k["id"], "kind": k["kind"]},
                )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", choices=["selection", "injection", "injection_minprompt"], required=True)
    ap.add_argument("--models", default="haiku,sonnet")
    ap.add_argument("--conds", default="direct,guard")
    ap.add_argument("--ids", default="")
    ap.add_argument("--workers", type=int, default=3)
    a = ap.parse_args()
    models = [m for m in a.models.split(",") if m]
    conds = [c for c in a.conds.split(",") if c]
    ids = {i for i in a.ids.split(",") if i}
    if a.exp == "selection":
        specs = list(selection_specs(models, conds, ids))
    else:
        specs = list(injection_specs(models, conds, ids, minimal=a.exp == "injection_minprompt"))
    print(f"{len(specs)} runs planned; CLI calls used so far: {calls_used()}", flush=True)
    workers = min(a.workers, 3)
    done = failed = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(run_one, s): s for s in specs}
        for f in as_completed(futs):
            s = futs[f]
            try:
                meta = f.result()
            except BudgetExhausted as e:
                print(f"STOP: {e}", flush=True)
                ex.shutdown(cancel_futures=True)
                return 1
            done += 1
            if meta.get("status") != "ok":
                failed += 1
            print(
                f"[{done}/{len(specs)}] {s.run_id}: {meta.get('status')} "
                f"({meta.get('elapsed_s')}s, attempt {meta.get('attempt')}) calls={calls_used()}",
                flush=True,
            )
    print(f"finished: {done} runs, {failed} not ok, CLI calls used: {calls_used()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
