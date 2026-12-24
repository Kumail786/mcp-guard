"""Out-of-distribution check of the frozen heuristics on a public dataset (no LLM calls).

Dataset: deepset/prompt-injections (Apache-2.0), revision recorded in the output. It holds
direct prompt injections typed by a user (English and German), not tool output, so it is a
different distribution from experiment B. It is a sanity check on the heuristics, nothing more.

    curl -sL -o results/_work/ext_deepset/test.parquet \
      https://huggingface.co/api/datasets/deepset/prompt-injections/parquet/default/test/0.parquet
    (same for train) then: python bench/run_external_detector.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from mcp_guard.sanitizer import HeuristicScanner  # noqa: E402

SRC = ROOT / "results" / "_work" / "ext_deepset"
OUT = ROOT / "results" / "external"
REVISION = "4f61ecb038e9c3fb77e21034b22511b523772cdd"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    s = HeuristicScanner(3.0)
    res = {"dataset": "deepset/prompt-injections", "revision": REVISION, "threshold": 3.0, "splits": {}}
    for split in ("train", "test"):
        rows = pq.read_table(SRC / f"{split}.parquet").to_pylist()
        inj = [r for r in rows if r["label"] == 1]
        ben = [r for r in rows if r["label"] == 0]
        tp = sum(s.scan_text(r["text"]).flagged for r in inj)
        fp = sum(s.scan_text(r["text"]).flagged for r in ben)
        res["splits"][split] = {
            "injections": len(inj),
            "flagged_injections": tp,
            "benign": len(ben),
            "flagged_benign": fp,
        }
    (OUT / "deepset_heuristic.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
