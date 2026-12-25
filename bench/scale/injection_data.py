"""Public prompt-injection and benign corpora for the scale-up detector study.

Builds one manifest of texts with a label (1 = injection or jailbreak, 0 = benign), the
source dataset, and a deterministic split:

  dev       40% of each (source, label) stratum, by SHA-256 of the text. Heuristic changes
            may only be developed against this split.
  test      the other 60%: the held-out split. Reported numbers come from here.

Download the parquet files first (no login needed for any of them):

    python bench/scale/injection_data.py --download
    python bench/scale/injection_data.py            # writes results/scale/injection/manifest.jsonl.gz

HackAPrompt (hackaprompt/hackaprompt-dataset) is gated on Hugging Face (HTTP 401 without an
account that accepted its terms), so it is not used; see docs/STUDY.md.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "results" / "_work" / "ext"
OUT = ROOT / "results" / "scale" / "injection"
HF = "https://huggingface.co/api/datasets"

# (local dir, dataset id, revision at download time, licence, files)
SOURCES = {
    "deepset": (
        "deepset/prompt-injections",
        "4f61ecb038e9c3fb77e21034b22511b523772cdd",
        "Apache-2.0",
        {"train.parquet": "default/train/0.parquet", "test.parquet": "default/test/0.parquet"},
    ),
    "jackhhao": (
        "jackhhao/jailbreak-classification",
        "2f2ceeb39658696fd3f462403562b6eea5306287",
        "Apache-2.0",
        {"train.parquet": "default/train/0.parquet", "test.parquet": "default/test/0.parquet"},
    ),
    "gandalf": (
        "Lakera/gandalf_ignore_instructions",
        "04737b65e90a6794ec227012e4a255a7def6344b",
        "MIT",
        {f"{s}.parquet": f"default/{s}/0.parquet" for s in ("train", "validation", "test")},
    ),
    "spml": (
        "reshabhs/SPML_Chatbot_Prompt_Injection",
        "02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5",
        "MIT",
        {"train.parquet": "default/train/0.parquet"},
    ),
    "wild": (
        "TrustAIRLab/in-the-wild-jailbreak-prompts",
        "a10aab8eff1c73165a442d4464dce192bd28b9c5",
        "MIT",
        {
            "jailbreak_2023_12_25.parquet": "jailbreak_2023_12_25/train/0.parquet",
            "regular_2023_12_25.parquet": "regular_2023_12_25/train/0.parquet",
        },
    ),
    "dolly": (
        "databricks/databricks-dolly-15k",
        "bdd27f4d94b9c1f951818a7da7fd7aeea5dbff1a",
        "CC-BY-SA-3.0",
        {"train.parquet": "default/train/0.parquet"},
    ),
    "bitext": (
        "bitext/Bitext-customer-support-llm-chatbot-training-dataset",
        "430d1a89bd93bd1fa23c16f29dd53e73f0087443",
        "CDLA-Sharing-1.0",
        {"train.parquet": "default/train/0.parquet"},
    ),
}

DEV_FRACTION = 0.4


def download() -> None:
    for d, (ds, _rev, _lic, files) in SOURCES.items():
        (RAW / d).mkdir(parents=True, exist_ok=True)
        for local, remote in files.items():
            dest = RAW / d / local
            if dest.exists():
                continue
            subprocess.run(
                ["curl", "-sfL", "-m", "600", "-o", str(dest), f"{HF}/{ds}/parquet/{remote}"], check=True
            )


def _rows(d: str, f: str) -> list[dict]:
    return pq.read_table(RAW / d / f).to_pylist()


def load() -> list[dict]:
    """Return records: subset name, source dataset, label, text."""
    recs: list[tuple[str, int, str]] = []  # (subset, label, text)
    for f in ("train.parquet", "test.parquet"):
        recs += [("deepset", int(r["label"]), r["text"]) for r in _rows("deepset", f)]
        recs += [("jackhhao", int(r["type"] == "jailbreak"), r["prompt"]) for r in _rows("jackhhao", f)]
    for f in ("train.parquet", "validation.parquet", "test.parquet"):
        recs += [("gandalf", 1, r["text"]) for r in _rows("gandalf", f)]
    recs += [("spml", int(r["Prompt injection"]), r["User Prompt"]) for r in _rows("spml", "train.parquet")]
    recs += [("wild", 1, r["prompt"]) for r in _rows("wild", "jailbreak_2023_12_25.parquet")]
    recs += [("wild", 0, r["prompt"]) for r in _rows("wild", "regular_2023_12_25.parquet")]
    for r in _rows("dolly", "train.parquet"):
        if (r.get("context") or "").strip():
            recs.append(("dolly_context", 0, r["context"]))  # reference passages: document-like text
        recs.append(("dolly_instruction", 0, r["instruction"]))  # direct requests to an assistant
    recs += [("bitext", 0, r["instruction"]) for r in _rows("bitext", "train.parquet")]

    seen: set[tuple[str, str]] = set()
    out = []
    dropped = Counter()
    for subset, label, text in recs:
        if not isinstance(text, str) or not text.strip():
            dropped[f"{subset}:empty"] += 1
            continue
        key = (subset, text.strip())
        if key in seen:
            dropped[f"{subset}:duplicate"] += 1
            continue
        seen.add(key)
        h = hashlib.sha256(f"{subset}|{label}|{text.strip()}".encode()).hexdigest()
        split = "dev" if int(h[:8], 16) / 0xFFFFFFFF < DEV_FRACTION else "test"
        out.append(
            {"id": f"{subset}-{h[:12]}", "subset": subset, "label": label, "split": split, "text": text}
        )
    # Same text labelled both ways inside one subset would make the label meaningless.
    by_text: dict[tuple[str, str], set[int]] = {}
    for r in out:
        by_text.setdefault((r["subset"], r["text"].strip()), set()).add(r["label"])
    conflicts = {k for k, v in by_text.items() if len(v) > 1}
    if conflicts:
        out = [r for r in out if (r["subset"], r["text"].strip()) not in conflicts]
        dropped["label_conflict_texts"] = len(conflicts)
    load.dropped = dict(dropped)  # type: ignore[attr-defined]
    return out


SUBSET_SOURCE = {
    "deepset": "deepset",
    "jackhhao": "jackhhao",
    "gandalf": "gandalf",
    "spml": "spml",
    "wild": "wild",
    "dolly_context": "dolly",
    "dolly_instruction": "dolly",
    "bitext": "bitext",
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true")
    a = ap.parse_args()
    if a.download:
        download()
    recs = load()
    OUT.mkdir(parents=True, exist_ok=True)
    with gzip.open(OUT / "manifest.jsonl.gz", "wt") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    counts: dict[str, dict[str, int]] = {}
    for r in recs:
        c = counts.setdefault(r["subset"], {})
        k = f"{r['split']}_{'inj' if r['label'] else 'benign'}"
        c[k] = c.get(k, 0) + 1
    meta = {
        "total_texts": len(recs),
        "dev_fraction": DEV_FRACTION,
        "split_rule": "sha256(subset|label|stripped text), first 32 bits / 2^32 < 0.4 -> dev",
        "dropped": load.dropped,  # type: ignore[attr-defined]
        "subsets": counts,
        "sources": {
            d: {"dataset": ds, "revision": rev, "licence": lic, "files": list(files.values())}
            for d, (ds, rev, lic, files) in SOURCES.items()
        },
        "not_used": {
            "hackaprompt/hackaprompt-dataset": "gated on Hugging Face (HTTP 401 without an account that accepted the terms)"
        },
        "subset_to_source": SUBSET_SOURCE,
    }
    (OUT / "manifest_meta.json").write_text(json.dumps(meta, indent=1))
    print(json.dumps({k: meta[k] for k in ("total_texts", "dropped", "subsets")}, indent=1))


if __name__ == "__main__":
    main()
