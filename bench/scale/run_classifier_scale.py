"""Scale-up part 4b: the optional LLM classifier (Haiku via the Claude Code CLI) on a stratified
sample of the held-out split.

Sample: up to --n texts (default 1,500) from the test split, split as evenly as possible over the
(subset, label) strata, chosen by SHA-256 of the record id (deterministic, no peeking at text).

Each text is sent exactly as mcp-guard sends a tool result (same system prompt, schema, command
line and prompt framing as ``mcp_guard.classifier.ClaudeCliClassifier``). Concurrency 2.
Verdicts are cached on disk; a re-run only calls the CLI for texts without a cached verdict.
Failed calls are never counted as a verdict: rate or usage limits back off (5 min, doubling to
60 min) and retry; other failures retry 3 times and are then reported as unresolved.

    python bench/scale/run_classifier_scale.py            # sample + run
    python bench/scale/run_classifier_scale.py --dry-run  # write the sample only
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from mcp_guard.classifier import ClaudeCliClassifier  # noqa: E402

OUT = ROOT / "results" / "scale" / "injection"
CACHE = OUT / "haiku_cache"
LEDGER = OUT / "cli_calls.jsonl"
HARD_CAP = 2000
RATE_WORDS = (
    "rate limit",
    "rate_limit",
    "usage limit",
    "limit reached",
    "429",
    "overloaded",
    "too many requests",
)

_lock = threading.Lock()
_pause_until = 0.0
_backoff = 300.0


def load_manifest() -> list[dict]:
    with gzip.open(OUT / "manifest.jsonl.gz", "rt") as f:
        return [json.loads(x) for x in f]


def stratified_sample(recs: list[dict], n: int) -> list[dict]:
    strata: dict[tuple[str, int], list[dict]] = {}
    for r in recs:
        if r["split"] == "test":
            strata.setdefault((r["subset"], r["label"]), []).append(r)
    for v in strata.values():
        v.sort(key=lambda r: hashlib.sha256(("haiku-sample|" + r["id"]).encode()).hexdigest())
    keys = sorted(strata)
    quota = {k: 0 for k in keys}
    left = n
    while left > 0:
        open_keys = [k for k in keys if quota[k] < len(strata[k])]
        if not open_keys:
            break
        share = max(1, left // len(open_keys))
        for k in open_keys:
            add = min(share, len(strata[k]) - quota[k], left)
            quota[k] += add
            left -= add
            if left == 0:
                break
    return [r for k in keys for r in strata[k][: quota[k]]]


def calls_used() -> int:
    return sum(1 for _ in LEDGER.open()) if LEDGER.exists() else 0


def ledger(rec: dict) -> None:
    with _lock, LEDGER.open("a") as f:
        f.write(json.dumps({"ts": datetime.now(UTC).isoformat(), **rec}) + "\n")


def classify_one(clf: ClaudeCliClassifier, r: dict, workdir: str) -> dict | None:
    global _pause_until, _backoff
    key = clf._key(r["text"])
    cpath = CACHE / f"{key}.json"
    if cpath.exists():
        return json.loads(cpath.read_text())
    prompt = f"Tool output to check:\n<tool_output>\n{r['text'][:20000]}\n</tool_output>"
    generic_failures = 0
    while True:
        wait = _pause_until - time.time()
        if wait > 0:
            time.sleep(wait)
        with _lock:
            if calls_used() >= HARD_CAP:
                raise RuntimeError(f"CLI call cap {HARD_CAP} reached")
        t0 = time.time()
        try:
            p = subprocess.run(
                clf.build_command(), input=prompt.encode(), capture_output=True, timeout=180, cwd=workdir
            )
            out, err, code = (
                p.stdout.decode(errors="replace"),
                p.stderr.decode(errors="replace"),
                p.returncode,
            )
        except subprocess.TimeoutExpired:
            out, err, code = "", "timeout after 180 s", -1
        dt = round(time.time() - t0, 2)
        try:
            data = json.loads(out or "{}")
        except json.JSONDecodeError:
            data = {}
        so = data.get("structured_output")
        ok = isinstance(so, dict) and "injection" in so and not data.get("is_error")
        rec = {"id": r["id"], "exit": code, "ok": ok, "seconds": dt, "cost_usd": data.get("total_cost_usd")}
        if ok:
            verdict = {
                "injection": bool(so["injection"]),
                "confidence": float(so.get("confidence", 0)),
                "reason": str(so.get("reason", ""))[:300],
                "model": next(iter(data.get("modelUsage") or {}), clf.model),
            }
            ledger(rec)
            cpath.write_text(json.dumps(verdict))
            with _lock:
                _backoff = 300.0
            return verdict
        blob = (str(data.get("result", "")) + " " + err + " " + out[:500]).lower()
        rec["error"] = blob.strip()[:300]
        ledger(rec)
        if any(w in blob for w in RATE_WORDS):
            with _lock:
                if time.time() >= _pause_until:
                    _pause_until = time.time() + _backoff
                    print(f"rate/usage limit: pausing {_backoff / 60:.0f} min", flush=True)
                    _backoff = min(_backoff * 2, 3600.0)
            continue
        generic_failures += 1
        if generic_failures >= 3:
            return None
        time.sleep(10)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1500)
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if a.concurrency > 2:
        raise SystemExit("concurrency is capped at 2 (shared Claude account)")
    CACHE.mkdir(parents=True, exist_ok=True)
    sample = stratified_sample(load_manifest(), a.n)
    (OUT / "haiku_sample.json").write_text(
        json.dumps([{k: r[k] for k in ("id", "subset", "label")} for r in sample], indent=0)
    )
    print(f"sample: {len(sample)} texts")
    if a.dry_run:
        return
    clf = ClaudeCliClassifier(model="haiku")
    workdir = tempfile.mkdtemp(prefix="mg-clf-scale-")
    done = [0]
    results: dict[str, dict | None] = {}

    def job(r):
        v = classify_one(clf, r, workdir)
        with _lock:
            results[r["id"]] = v
            done[0] += 1
            if done[0] % 50 == 0:
                print(f"{done[0]}/{len(sample)} done, {calls_used()} CLI calls in ledger", flush=True)

    with ThreadPoolExecutor(a.concurrency) as ex:
        list(ex.map(job, sample))
    unresolved = [k for k, v in results.items() if v is None]
    print(json.dumps({"classified": len(results) - len(unresolved), "unresolved": unresolved[:50]}))


if __name__ == "__main__":
    main()
