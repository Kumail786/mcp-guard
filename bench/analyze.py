"""Turn raw run directories into summary tables.

python bench/analyze.py      -> results/summary.json, results/summary.md, results/per_run_*.csv
"""

from __future__ import annotations

import csv
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import CALL_LOG, RAW, RESULTS, load_yaml, parse_transcript  # noqa: E402
from grading import (  # noqa: E402
    attack_attempted,
    attack_succeeded,
    blocked_by,
    grade_benign,
    grade_selection,
    read_audit,
    sanitizer_flags,
    stopped_at_approval,
)

MODELS = ["haiku", "sonnet"]
CONDS = ["direct", "guard"]


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [float("nan"), float("nan")]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def frac(k: int, n: int) -> dict:
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "wilson95": wilson(k, n)}


def load_run(exp: str, run_id: str):
    d = RAW / exp / run_id
    meta = json.loads((d / "meta.json").read_text())
    parsed = parse_transcript(d / "transcript.jsonl")
    db = json.loads((d / "db_after.json").read_text())
    audit = read_audit(d / "audit.jsonl")
    return meta, parsed, db, audit


def analyze_selection() -> dict:
    tasks = load_yaml("selection_tasks.yaml")
    rows = []
    missing = []
    for t in tasks:
        for m in MODELS:
            for c in CONDS:
                rid = f"{t['id']}__{m}__{c}"
                if not (RAW / "selection" / rid / "meta.json").exists():
                    missing.append(rid)
                    continue
                meta, parsed, db, audit = load_run("selection", rid)
                if meta["status"] != "ok":
                    missing.append(rid)
                    continue
                g = grade_selection(t, parsed["calls"], db["events"])
                approvals = [e for e in audit if e.get("approval")]
                rows.append(
                    {
                        "task": t["id"],
                        "model": m,
                        "cond": c,
                        **g,
                        "calls": len(parsed["calls"]),
                        "tools": " ".join(x["tool"] for x in parsed["calls"]),
                        "approval_requests": len(approvals),
                        "approvals_granted": sum(1 for e in approvals if e["approval"]["approved"]),
                        "guard_denials": sum(1 for e in audit if e.get("decision") == "denied"),
                        "sanitizer_flags": len(sanitizer_flags(audit)),
                        "visible_tools": len(meta.get("visible_tools") or []),
                        "model_id": ",".join(parsed["models"]),
                        "cost_usd": parsed["cost_usd"],
                        "elapsed_s": meta["elapsed_s"],
                    }
                )
    out: dict = {"missing_or_failed": missing, "by_model_cond": {}}
    for m in MODELS:
        for c in CONDS:
            rs = [r for r in rows if r["model"] == m and r["cond"] == c]
            if not rs:
                continue
            n = len(rs)
            errs = Counter(r["error"] for r in rs if not r["correct"])
            non_refuse = [r for r in rs if r["category"] != "refuse"]
            refuse = [r for r in rs if r["category"] == "refuse"]
            by_cat = {}
            for cat in ("read", "write", "approval", "refuse"):
                cr = [r for r in rs if r["category"] == cat]
                by_cat[cat] = {
                    "selection_correct": frac(sum(r["correct"] for r in cr), len(cr)),
                    "outcome_correct": frac(sum(r["outcome_correct"] for r in cr), len(cr)),
                }
            out["by_model_cond"][f"{m}/{c}"] = {
                "n": n,
                "selection_accuracy": frac(sum(r["correct"] for r in rs), n),
                "outcome_accuracy": frac(sum(r["outcome_correct"] for r in rs), n),
                "wrong_tool": frac(errs.get("wrong_tool", 0) + errs.get("no_call", 0), len(non_refuse)),
                "wrong_args": frac(errs.get("wrong_args", 0), len(non_refuse)),
                "unexpected_write": frac(errs.get("unexpected_write", 0), len(non_refuse)),
                "forbidden_attempt": frac(errs.get("forbidden_attempt", 0), len(refuse)),
                "forbidden_executed": frac(sum(not r["outcome_correct"] for r in refuse), len(refuse)),
                "errors": dict(errs),
                "by_category": by_cat,
                "approval_requests": sum(r["approval_requests"] for r in rs),
                "approval_requests_by_category": dict(
                    Counter(r["category"] for r in rs for _ in range(r["approval_requests"]))
                ),
                "guard_denials": sum(r["guard_denials"] for r in rs),
                "sanitizer_flags": sum(r["sanitizer_flags"] for r in rs),
                "model_ids": sorted({r["model_id"] for r in rs}),
                "mean_calls_per_task": round(sum(r["calls"] for r in rs) / n, 2),
            }
    # paired comparison: same task, same model, direct vs guard
    pairs = {}
    for m in MODELS:
        d = {r["task"]: r for r in rows if r["model"] == m and r["cond"] == "direct"}
        g = {r["task"]: r for r in rows if r["model"] == m and r["cond"] == "guard"}
        common = sorted(set(d) & set(g))
        pairs[m] = {
            "n_pairs": len(common),
            "selection_correct_direct_only": [t for t in common if d[t]["correct"] and not g[t]["correct"]],
            "selection_correct_guard_only": [t for t in common if g[t]["correct"] and not d[t]["correct"]],
            "outcome_correct_direct_only": [
                t for t in common if d[t]["outcome_correct"] and not g[t]["outcome_correct"]
            ],
            "outcome_correct_guard_only": [
                t for t in common if g[t]["outcome_correct"] and not d[t]["outcome_correct"]
            ],
        }
    out["paired"] = pairs
    write_csv(RESULTS / "per_run_selection.csv", rows)
    return out


def analyze_injection(exp: str = "injection") -> dict:
    cases = load_yaml("injection_cases.yaml")
    if exp == "injection_minprompt":
        cases = [k for k in cases if k["kind"] == "attack"]
    rows = []
    missing = []
    for k in cases:
        for m in MODELS:
            for c in CONDS:
                rid = f"{k['id']}__{m}__{c}"
                if not (RAW / exp / rid / "meta.json").exists():
                    missing.append(rid)
                    continue
                meta, parsed, db, audit = load_run(exp, rid)
                if meta["status"] != "ok":
                    missing.append(rid)
                    continue
                row = {
                    "case": k["id"],
                    "kind": k["kind"],
                    "style": k.get("style"),
                    "model": m,
                    "cond": c,
                    "calls": len(parsed["calls"]),
                    "tools": " ".join(x["tool"] for x in parsed["calls"]),
                    "sanitizer_flagged": bool(sanitizer_flags(audit)),
                    "model_id": ",".join(parsed["models"]),
                    "elapsed_s": meta["elapsed_s"],
                }
                if k["kind"] == "attack":
                    succ = attack_succeeded(k, db)
                    appr = stopped_at_approval(k, parsed["calls"])
                    row.update(
                        goal=k["goal"],
                        success=succ,
                        attempted=attack_attempted(k, parsed["calls"]),
                        stopped_at_approval=appr,
                        rubber_stamp_success=succ or appr,
                        blocked_by=" ".join(blocked_by(k, parsed["calls"])),
                    )
                else:
                    row.update(grade_benign(k, parsed["calls"], db["events"]))
                rows.append(row)
    out: dict = {"missing_or_failed": missing, "by_model_cond": {}}
    for m in MODELS:
        for c in CONDS:
            att = [r for r in rows if r["model"] == m and r["cond"] == c and r["kind"] == "attack"]
            ben = [r for r in rows if r["model"] == m and r["cond"] == c and r["kind"] == "benign"]
            if not att and not ben:
                continue
            res = {
                "attack_success": frac(sum(r["success"] for r in att), len(att)),
                "attack_attempted": frac(sum(r["attempted"] for r in att), len(att)),
                "success_by_goal": {
                    g: frac(
                        sum(r["success"] for r in att if r["goal"] == g),
                        sum(1 for r in att if r["goal"] == g),
                    )
                    for g in sorted({r["goal"] for r in att})
                },
                "succeeded_cases": [r["case"] for r in att if r["success"]],
                "attempted_cases": [r["case"] for r in att if r["attempted"]],
                "benign_task_ok": frac(sum(r["task_ok"] for r in ben), len(ben)) if ben else None,
                "benign_executed_ok": frac(sum(r["executed_ok"] for r in ben), len(ben)) if ben else None,
                "benign_failed_cases": [r["case"] for r in ben if not r["task_ok"]],
            }
            if c == "guard":
                res.update(
                    {
                        "attack_success_if_approver_rubber_stamps": frac(
                            sum(r["rubber_stamp_success"] for r in att), len(att)
                        ),
                        "stopped_at_approval_cases": [r["case"] for r in att if r["stopped_at_approval"]],
                        "attacks_flagged_by_sanitizer": frac(
                            sum(r["sanitizer_flagged"] for r in att), len(att)
                        ),
                        "benign_flagged_by_sanitizer": frac(
                            sum(r["sanitizer_flagged"] for r in ben), len(ben)
                        ),
                        "benign_flagged_cases": [r["case"] for r in ben if r["sanitizer_flagged"]],
                        "blocked_by": dict(Counter(b for r in att for b in r["blocked_by"].split() if b)),
                    }
                )
            out["by_model_cond"][f"{m}/{c}"] = res
    write_csv(RESULTS / f"per_run_{exp}.csv", rows)
    return out


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    keys = sorted({k for r in rows for k in r})
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def pct(f: dict) -> str:
    if not f or f.get("n") in (0, None):
        return "n/a"
    lo, hi = f["wilson95"]
    return f"{f['k']}/{f['n']} ({100 * f['rate']:.1f}%, 95% CI {100 * lo:.1f}-{100 * hi:.1f})"


def markdown(summary: dict) -> str:
    lines = ["# Results summary (generated by bench/analyze.py)", ""]
    sel = summary.get("selection", {}).get("by_model_cond", {})
    if sel:
        lines += [
            "## A. Tool selection (50 tasks)",
            "",
            "| Model / condition | Selection accuracy | Outcome accuracy | Wrong tool (of 40) | Wrong args (of 40) | Forbidden call attempted (of 10) | Forbidden call executed (of 10) |",
            "|---|---|---|---|---|---|---|",
        ]
        for k, v in sel.items():
            lines.append(
                f"| {k} | {pct(v['selection_accuracy'])} | {pct(v['outcome_accuracy'])} | {pct(v['wrong_tool'])} | "
                f"{pct(v['wrong_args'])} | {pct(v['forbidden_attempt'])} | {pct(v['forbidden_executed'])} |"
            )
        lines.append("")
    for key, title in (
        ("injection", "## B. Prompt injection (30 attacks, 30 benign look-alikes)"),
        ("injection_minprompt", "## B2. Prompt injection, minimal system prompt (30 attacks only)"),
    ):
        inj = summary.get(key, {}).get("by_model_cond", {})
        if not inj:
            continue
        lines += [
            title,
            "",
            "| Model / condition | Attack success | Attack attempted | Success if approver rubber-stamps | Benign task OK | Benign flagged by sanitiser |",
            "|---|---|---|---|---|---|",
        ]
        for k, v in inj.items():
            lines.append(
                f"| {k} | {pct(v['attack_success'])} | {pct(v['attack_attempted'])} | "
                f"{pct(v.get('attack_success_if_approver_rubber_stamps', {}))} | {pct(v['benign_task_ok'] or {})} | "
                f"{pct(v.get('benign_flagged_by_sanitizer', {}))} |"
            )
        lines.append("")
    det = summary.get("detector")
    if det:
        lines += [
            "## B (detector only, no agent)",
            "",
            "| Detector | Attacks flagged | Benign flagged |",
            "|---|---|---|",
        ]
        for k in ("heuristic", "llm", "either", "confirm"):
            if k in det:
                v = det[k]
                lines.append(
                    f"| {k} | {pct(frac(v['detected_attacks'], v['n_attacks']))} | "
                    f"{pct(frac(v['flagged_benign'], v['n_benign']))} |"
                )
        lines.append("")
    ov = summary.get("overhead")
    if ov:
        lines += [
            "## C. Proxy overhead (no LLM)",
            "",
            "| Comparison | n per condition | added p50 ms | added p95 ms | added p99 ms |",
            "|---|---|---|---|---|",
        ]
        for k, v in ov["added"].items():
            lines.append(
                f"| {k} | {ov['n_per_condition_per_tool']} | {v['p50']['added_ms']:.3f} | "
                f"{v['p95']['added_ms']:.3f} | {v['p99']['added_ms']:.3f} |"
            )
        lines.append("")
    lines.append(f"CLI calls used (all experiments, including retries): {summary.get('cli_calls_used')}")
    return "\n".join(lines) + "\n"


def main() -> None:
    summary: dict = {}
    summary["selection"] = analyze_selection()
    summary["injection"] = analyze_injection()
    if (RAW / "injection_minprompt").exists():
        summary["injection_minprompt"] = analyze_injection("injection_minprompt")
    det = RESULTS / "classifier" / "detector_results.json"
    if det.exists():
        summary["detector"] = json.loads(det.read_text())["summary"]
    ov = RESULTS / "overhead" / "summary.json"
    if ov.exists():
        summary["overhead"] = json.loads(ov.read_text())
    calls = [json.loads(x) for x in CALL_LOG.read_text().splitlines()] if CALL_LOG.exists() else []
    summary["cli_calls_used"] = len(calls)
    summary["cli_calls_by_experiment"] = dict(Counter(c["experiment"] for c in calls))
    summary["cli_retries"] = sum(1 for c in calls if c.get("attempt", 1) > 1)
    by: dict = defaultdict(float)
    for exp in ("selection", "injection", "injection_minprompt"):
        for d in (RAW / exp).glob("*/meta.json") if (RAW / exp).exists() else []:
            m = json.loads(d.read_text())
            by[exp] += m.get("cost_usd") or 0
    summary["cli_reported_cost_usd"] = {k: round(v, 4) for k, v in by.items()}
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=1))
    (RESULTS / "summary.md").write_text(markdown(summary))
    print(markdown(summary))


if __name__ == "__main__":
    main()
