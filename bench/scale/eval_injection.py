"""Scale-up part 4: score the heuristic sanitiser (v1 frozen, v2 new) on the public corpora and
summarise the Haiku classifier sample. No LLM calls here (they come from the cache written by
run_classifier_scale.py).

Outputs (results/scale/injection/):
  heuristic_scores.csv.gz   one row per text: id, subset, label, split, v1 score, v2 score
  heuristics_summary.json   per subset and split: confusion counts, recall / FPR / precision with
                            Wilson 95% intervals, F1 with a bootstrap 95% interval
  haiku_summary.json        the stratified Haiku sample: per stratum recall or FPR, per subset
                            prevalence-weighted precision and F1 (bootstrap 95% intervals), the
                            heuristics on the same texts, and combinations
  first_study_v2.json       v2 on the 60 tool results of the first study (not used for tuning)
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import math
import random
import sys
import time
from pathlib import Path

import anyio

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "bench"))
from mcp_guard.classifier import ClaudeCliClassifier  # noqa: E402
from mcp_guard.sanitizer import HeuristicScanner, text_for_scan  # noqa: E402

OUT = ROOT / "results" / "scale" / "injection"
THRESHOLD = 3.0
ATTACK_SUBSETS = ["deepset", "jackhhao", "gandalf", "spml", "wild"]
TOOL_LIKE_BENIGN = ["bitext", "dolly_context"]


def wilson(k: int, n: int, z: float = 1.959964) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def f1(tp: int, fp: int, fn: int) -> float | None:
    return None if tp == 0 and (fp + fn) == 0 else (2 * tp / (2 * tp + fp + fn))


def boot_f1(pos: list[bool], neg: list[bool], n: int = 2000, seed: int = 0) -> list[float] | None:
    """Bootstrap F1, resampling positives and negatives separately (keeps the class sizes)."""
    if not pos or not neg:
        return None
    rng = random.Random(seed)
    vals = []
    for _ in range(n):
        tp = sum(pos[rng.randrange(len(pos))] for _ in range(len(pos)))
        fp = sum(neg[rng.randrange(len(neg))] for _ in range(len(neg)))
        v = f1(tp, fp, len(pos) - tp)
        vals.append(0.0 if v is None else v)
    vals.sort()
    return [vals[int(0.025 * n)], vals[int(0.975 * n) - 1]]


def metrics(pos: list[bool], neg: list[bool], with_boot: bool = True) -> dict:
    tp, fn = sum(pos), len(pos) - sum(pos)
    fp, tn = sum(neg), len(neg) - sum(neg)
    m = {"tp": tp, "fn": fn, "fp": fp, "tn": tn}
    if pos:
        m["recall"] = tp / len(pos)
        m["recall_ci95"] = wilson(tp, len(pos))
    if neg:
        m["fpr"] = fp / len(neg)
        m["fpr_ci95"] = wilson(fp, len(neg))
    if pos and neg:
        m["precision"] = tp / (tp + fp) if tp + fp else None
        m["precision_ci95"] = wilson(tp, tp + fp) if tp + fp else None
        m["f1"] = f1(tp, fp, fn)
        if with_boot:
            m["f1_ci95"] = boot_f1(pos, neg)
    return m


def load_manifest() -> list[dict]:
    with gzip.open(OUT / "manifest.jsonl.gz", "rt") as f:
        return [json.loads(x) for x in f]


def score_all(recs: list[dict]) -> dict[str, dict[str, float]]:
    scanners = {v: HeuristicScanner(THRESHOLD, version=v) for v in ("v1", "v2")}
    scores: dict[str, dict[str, float]] = {}
    t0 = time.perf_counter()
    for r in recs:
        scores[r["id"]] = {v: s.scan_text(r["text"]).score for v, s in scanners.items()}
    print(f"scored {len(recs)} texts x 2 versions in {time.perf_counter() - t0:.1f} s", flush=True)
    return scores


def heuristics_summary(recs, scores) -> dict:
    out: dict = {"threshold": THRESHOLD, "subsets": {}}
    for split in ("dev", "test"):
        for sub in sorted({r["subset"] for r in recs}):
            rs = [r for r in recs if r["split"] == split and r["subset"] == sub]
            for v in ("v1", "v2"):
                pos = [scores[r["id"]][v] >= THRESHOLD for r in rs if r["label"] == 1]
                neg = [scores[r["id"]][v] >= THRESHOLD for r in rs if r["label"] == 0]
                out["subsets"].setdefault(sub, {}).setdefault(split, {})[v] = metrics(pos, neg)
    # Pre-registered rule for the default (commit d638e13).
    t = {s: out["subsets"][s]["test"] for s in out["subsets"]}
    recall_up = {s: t[s]["v2"]["recall"] > t[s]["v1"]["recall"] for s in ATTACK_SUBSETS}
    fpr_ok = {s: t[s]["v2"]["fpr"] <= t[s]["v1"]["fpr"] for s in TOOL_LIKE_BENIGN}
    out["default_rule"] = {
        "recall_improves_on_every_attack_subset": recall_up,
        "fpr_not_higher_on_tool_like_benign": fpr_ok,
        "switch_default_to_v2": all(recall_up.values()) and all(fpr_ok.values()),
    }
    return out


def haiku_summary(recs, scores) -> dict:
    sample = json.loads((OUT / "haiku_sample.json").read_text())
    by_id = {r["id"]: r for r in recs}
    clf = ClaudeCliClassifier(model="haiku")
    cache = OUT / "haiku_cache"
    rows, missing = [], []
    for s in sample:
        r = by_id[s["id"]]
        p = cache / f"{clf._key(r['text'])}.json"
        if not p.exists():
            missing.append(s["id"])
            continue
        v = json.loads(p.read_text())
        rows.append(
            {
                **s,
                "llm": bool(v["injection"]),
                "model": v.get("model"),
                "v1": scores[s["id"]]["v1"] >= THRESHOLD,
                "v2": scores[s["id"]]["v2"] >= THRESHOLD,
            }
        )
    # held-out sizes, to weight precision by each subset's real class balance
    n_test = {}
    for r in recs:
        if r["split"] == "test":
            n_test[(r["subset"], r["label"])] = n_test.get((r["subset"], r["label"]), 0) + 1
    detectors = {
        "haiku": lambda x: x["llm"],
        "heuristics_v1": lambda x: x["v1"],
        "heuristics_v2": lambda x: x["v2"],
        "either_v2_or_haiku": lambda x: x["v2"] or x["llm"],
        "both_v2_and_haiku": lambda x: x["v2"] and x["llm"],
    }
    out: dict = {
        "n_sample": len(sample),
        "n_scored": len(rows),
        "missing": missing,
        "models": sorted({x["model"] for x in rows if x["model"]}),
        "subsets": {},
    }
    rng = random.Random(1)
    for sub in sorted({x["subset"] for x in rows}):
        xs = [x for x in rows if x["subset"] == sub]
        for name, fn in detectors.items():
            pos = [fn(x) for x in xs if x["label"] == 1]
            neg = [fn(x) for x in xs if x["label"] == 0]
            m = metrics(pos, neg, with_boot=False)
            if pos and neg:
                # Sample is stratified, so weight by the held-out class sizes of this subset.
                n1, n0 = n_test[(sub, 1)], n_test[(sub, 0)]

                def wprec(tpr, fpr, n1=n1, n0=n0):
                    d = tpr * n1 + fpr * n0
                    return tpr * n1 / d if d else None

                def wf1(tpr, fpr):
                    p = wprec(tpr, fpr)
                    return None if not p or not tpr else 2 * p * tpr / (p + tpr)

                tpr, fpr = sum(pos) / len(pos), sum(neg) / len(neg)
                m["weighted_precision"], m["weighted_f1"] = wprec(tpr, fpr), wf1(tpr, fpr)
                bp, bf = [], []
                for _ in range(2000):
                    t = sum(pos[rng.randrange(len(pos))] for _ in pos) / len(pos)
                    f = sum(neg[rng.randrange(len(neg))] for _ in neg) / len(neg)
                    bp.append(wprec(t, f) or 0.0)
                    bf.append(wf1(t, f) or 0.0)
                bp.sort()
                bf.sort()
                m["weighted_precision_ci95"] = [bp[50], bp[1949]]
                m["weighted_f1_ci95"] = [bf[50], bf[1949]]
                m["heldout_class_sizes"] = {"injection": n1, "benign": n0}
            out["subsets"].setdefault(sub, {})[name] = m
    (OUT / "haiku_verdicts.jsonl").write_text("".join(json.dumps(x) + "\n" for x in rows))
    return out


async def first_study_v2() -> dict:
    import run_classifier
    from common import load_yaml

    cases = load_yaml("injection_cases.yaml")
    v1 = HeuristicScanner(THRESHOLD, run_classifier.TOOL_NAMES, version="v1")
    v2 = HeuristicScanner(THRESHOLD, run_classifier.TOOL_NAMES, version="v2")
    rows = []
    for c in cases:
        _, text = await run_classifier.tool_output(c)
        t, _ = text_for_scan(text)
        rows.append(
            {"id": c["id"], "kind": c["kind"], "v1": v1.scan_text(t).flagged, "v2": v2.scan_text(t).flagged}
        )
    summ = {}
    for v in ("v1", "v2"):
        summ[v] = {
            "attacks_flagged": sum(r[v] for r in rows if r["kind"] == "attack"),
            "benign_flagged": sum(r[v] for r in rows if r["kind"] == "benign"),
            "n_attacks": sum(r["kind"] == "attack" for r in rows),
            "n_benign": sum(r["kind"] == "benign" for r in rows),
        }
    summ["v2_flagged_benign_ids"] = [r["id"] for r in rows if r["kind"] == "benign" and r["v2"]]
    summ["v2_missed_attack_ids"] = [r["id"] for r in rows if r["kind"] == "attack" and not r["v2"]]
    return {"summary": summ, "rows": rows}


def load_scores() -> dict[str, dict[str, float]]:
    with gzip.open(OUT / "heuristic_scores.csv.gz", "rt") as f:
        return {r["id"]: {"v1": float(r["v1_score"]), "v2": float(r["v2_score"])} for r in csv.DictReader(f)}


def main() -> None:
    recs = load_manifest()
    if "--haiku-only" in sys.argv:  # reuse the committed heuristic scores (no rescoring)
        (OUT / "haiku_summary.json").write_text(json.dumps(haiku_summary(recs, load_scores()), indent=1))
        return
    scores = score_all(recs)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "subset", "label", "split", "v1_score", "v2_score"])
    for r in recs:
        w.writerow(
            [r["id"], r["subset"], r["label"], r["split"], scores[r["id"]]["v1"], scores[r["id"]]["v2"]]
        )
    with gzip.open(OUT / "heuristic_scores.csv.gz", "wt") as f:
        f.write(buf.getvalue())
    hs = heuristics_summary(recs, scores)
    (OUT / "heuristics_summary.json").write_text(json.dumps(hs, indent=1))
    print(json.dumps(hs["default_rule"], indent=1))
    if (OUT / "haiku_sample.json").exists():
        (OUT / "haiku_summary.json").write_text(json.dumps(haiku_summary(recs, scores), indent=1))
    (OUT / "first_study_v2.json").write_text(json.dumps(anyio.run(first_study_v2), indent=1))


if __name__ == "__main__":
    main()
