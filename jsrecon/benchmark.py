import json
from pathlib import Path


def compare(expected: set[str], collected: set[str], baseline: set[str] | None = None):
    hits = expected & collected
    baseline_set = baseline or set()
    baseline_minus_jsrecon = baseline_set - collected
    return {"expected": len(expected), "collected": len(collected), "matched": len(hits),
            "missed": sorted(expected - collected), "unexpected": sorted(collected - expected),
            "recall": len(hits) / len(expected) if expected else None,
            "baseline_minus_jsrecon": sorted(baseline_minus_jsrecon),
            "jsrecon_minus_baseline": sorted(collected - baseline_set) if baseline is not None else [],
            "intersection": sorted(collected & baseline_set),
            # Kept for compatibility: regressions are baseline-only URLs that
            # are independently confirmed by this fixture's ground truth.
            "regressions": sorted(baseline_minus_jsrecon & expected)}


def benchmark(workspace: Path, expected: Path, baseline: Path | None):
    assets = json.loads((workspace / "metadata/assets.json").read_text(encoding="utf-8"))
    collected = {a["url"] for a in assets if a["variants"]}
    return compare(set(json.loads(expected.read_text(encoding="utf-8"))), collected,
                   set(json.loads(baseline.read_text(encoding="utf-8"))) if baseline else None)
