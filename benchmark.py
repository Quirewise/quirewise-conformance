#!/usr/bin/env python3
"""Read benchmark: latency and peak RSS against the CI budgets.

Samples one readable entry per format (or --samples per format), runs the CLI
with a fresh process, and records wall time plus the maximum RSS observed by
polling the child process.

Usage:
    python benchmark.py --quirewise path/to/quirewise.exe \
        --corpus corpus/manifest.json --report reports/benchmark.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

try:
    import psutil
except Exception:  # noqa: BLE001 - optional benchmark dependency
    psutil = None


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[int(round((len(ordered) - 1) * fraction))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quirewise", required=True)
    parser.add_argument("--corpus", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "corpus", "manifest.json"))
    parser.add_argument("--report", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "reports", "benchmark.json"))
    parser.add_argument("--samples", type=int, default=3,
                        help="runs per representative format")
    parser.add_argument("--thresholds", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "config", "thresholds.json"))
    args = parser.parse_args()

    with open(args.corpus, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    base = os.path.dirname(os.path.abspath(args.corpus))
    representatives = {}
    for entry in manifest.get("entries", []):
        if not entry.get("path"):
            continue
        if not entry.get("expect", {}).get("read_ok", True):
            continue
        if entry.get("expect", {}).get("repair_level"):
            continue
        representatives.setdefault(entry["format"], entry)
    if not representatives:
        print("benchmark: no readable entries", file=sys.stderr)
        return 2

    durations = []
    peaks = []
    per_format = {}
    for fmt, entry in sorted(representatives.items()):
        path = os.path.join(base, entry["path"])
        for _ in range(args.samples):
            started = time.monotonic()
            process = subprocess.Popen(
                [args.quirewise, "read", path, "--format", fmt, "--json"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            peak = 0
            if psutil is not None:
                try:
                    child = psutil.Process(process.pid)
                    while process.poll() is None:
                        try:
                            peak = max(peak, child.memory_info().rss)
                        except psutil.Error:
                            break
                        time.sleep(0.002)
                except psutil.Error:
                    pass
            process.wait()
            elapsed = (time.monotonic() - started) * 1000.0
            durations.append(elapsed)
            peaks.append(peak / (1024.0 * 1024.0))
            per_format.setdefault(fmt, []).append(round(elapsed, 1))
    with open(args.thresholds, "r", encoding="utf-8") as handle:
        thresholds = json.load(handle).get("performance", {})
    latency_limit = thresholds.get("p95_latency_ms_ci_max", 200)
    memory_limit = thresholds.get("peak_memory_mb_ci_max", 256)
    report = {
        "schema_version": "1.0",
        "tool": "quirewise-benchmark",
        "samples": len(durations),
        "formats": len(per_format),
        "latency_ms": {
            "p50": round(percentile(durations, 0.50), 1),
            "p95": round(percentile(durations, 0.95), 1),
            "max": round(max(durations), 1),
            "limit": latency_limit,
            "result": "pass" if percentile(durations, 0.95) <= latency_limit else "fail",
        },
        "memory_mb": {
            "max": round(max(peaks), 1) if peaks else None,
            "limit": memory_limit,
            "result": "pass" if not peaks or max(peaks) <= memory_limit else "fail",
            "measured": psutil is not None,
        },
        "per_format_ms": {fmt: values for fmt, values in sorted(per_format.items())},
    }
    report["result"] = (
        "pass" if report["latency_ms"]["result"] == "pass"
        and report["memory_mb"]["result"] == "pass" else "fail")
    os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
    with open(args.report, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    print("benchmark: p95 %.1f ms, peak %.1f MB, result %s -> %s"
          % (report["latency_ms"]["p95"], report["memory_mb"]["max"] or 0,
             report["result"], args.report))
    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
