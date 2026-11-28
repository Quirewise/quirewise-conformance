#!/usr/bin/env python3
"""Deterministic mutation fuzzer for the Quirewise read path.

This is the process-level fuzz gate used by G5 when libFuzzer/AFL are not
available in the environment: each iteration mutates a corpus seed, runs the
CLI under the configured timeout and sanitizer build, and rejects crashes,
sanitizer reports and INTERNAL (exit 7) results.

It is intentionally deterministic: the same --seed and --iterations reproduce
the same corpus of mutated inputs, and every failure is saved under --workdir.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

DEFAULT_CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus", "manifest.json")
DEFAULT_WORKDIR = os.path.join(tempfile.gettempdir(), "quirewise-fuzz")
ALLOWED_EXITS = {0, 2, 3, 4, 5, 6, 8, 9}
SANITIZER_MARKERS = (
    "AddressSanitizer",
    "LeakSanitizer",
    "UndefinedBehaviorSanitizer",
    "runtime error:",
    "Sanitizer CHECK failed",
)


def load_seeds(manifest_path):
    with open(manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    base = os.path.dirname(os.path.abspath(manifest_path))
    seeds = []
    for entry in manifest.get("entries", []):
        if not entry.get("path"):
            continue
        if not entry.get("expect", {}).get("read_ok", True):
            continue
        path = os.path.join(base, entry["path"])
        if os.path.exists(path):
            seeds.append((entry["id"], entry["format"], path))
    return seeds


def mutate(data, rng):
    mutable = bytearray(data)
    if not mutable:
        mutable = bytearray(b"seed")
    choice = rng.randrange(6)
    if choice == 0:
        position = rng.randrange(len(mutable))
        mutable[position] ^= 1 << rng.randrange(8)
    elif choice == 1:
        position = rng.randrange(len(mutable))
        length = min(len(mutable) - position, rng.randrange(1, 33))
        mutable[position:position + length] = b"\xff" * length
    elif choice == 2:
        mutable = mutable[: rng.randrange(0, len(mutable))]
    elif choice == 3:
        position = rng.randrange(len(mutable) + 1)
        chunk = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 65)))
        mutable[position:position] = chunk
    elif choice == 4:
        position = rng.randrange(len(mutable))
        length = min(len(mutable) - position, rng.randrange(1, 129))
        mutable[position:position] = mutable[position:position + length]
    else:
        position = rng.randrange(len(mutable))
        length = min(len(mutable) - position, rng.randrange(1, 65))
        mutable[position:position + length] = b"\x00" * length
    return bytes(mutable), choice


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    index = int(round((len(ordered) - 1) * fraction))
    return ordered[index]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quirewise", required=True)
    parser.add_argument("--corpus", default=DEFAULT_CORPUS)
    parser.add_argument("--iterations", type=int, default=200)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--workdir", default=DEFAULT_WORKDIR)
    parser.add_argument("--report", default=None)
    parser.add_argument("--format", action="append", dest="formats")
    parser.add_argument("--max-bytes", type=int, default=4 * 1024 * 1024)
    args = parser.parse_args()

    seeds = load_seeds(args.corpus)
    if args.formats:
        wanted = {value.lower() for value in args.formats}
        seeds = [seed for seed in seeds if seed[1].lower() in wanted]
    if not seeds:
        print("fuzz: no seeds selected", file=sys.stderr)
        return 2
    os.makedirs(args.workdir, exist_ok=True)
    rng = random.Random(args.seed)
    durations = []
    failures = []
    exits = {}
    per_format = {}
    for iteration in range(args.iterations):
        entry_id, fmt, seed_path = seeds[rng.randrange(len(seeds))]
        with open(seed_path, "rb") as handle:
            data = handle.read()[: args.max_bytes]
        mutated, strategy = mutate(data, rng)
        if len(mutated) > args.max_bytes:
            mutated = mutated[: args.max_bytes]
        case_name = "iter%04d-%s" % (iteration, entry_id)
        case_path = os.path.join(args.workdir, case_name + ".bin")
        with open(case_path, "wb") as handle:
            handle.write(mutated)
        repair = ("R1", "R2", "R3")[iteration % 3]
        started = time.monotonic()
        try:
            result = subprocess.run(
                [args.quirewise, "read", case_path, "--format", fmt,
                 "--repair", repair],
                capture_output=True,
                timeout=args.timeout,
            )
            timed_out = False
        except subprocess.TimeoutExpired:
            result = None
            timed_out = True
        elapsed_ms = (time.monotonic() - started) * 1000.0
        durations.append(elapsed_ms)
        exits[result.returncode if result is not None else "timeout"] = (
            exits.get(result.returncode if result is not None else "timeout", 0) + 1
        )
        per_format.setdefault(fmt, {"iterations": 0, "failures": 0})
        per_format[fmt]["iterations"] += 1
        failure = None
        if timed_out:
            failure = "timeout after %.1fs" % args.timeout
        else:
            stderr = result.stderr.decode("utf-8", "replace")
            stdout = result.stdout.decode("utf-8", "replace")
            combined = stderr + stdout
            for marker in SANITIZER_MARKERS:
                if marker in combined:
                    failure = "sanitizer report: %s" % marker
                    break
            if failure is None and result.returncode < 0:
                failure = "crashed with return code %d" % result.returncode
            if failure is None and result.returncode in (0xC0000005, 0xC0000409, 0xC00000FD):
                failure = "crashed with Windows exception 0x%X" % result.returncode
            if failure is None and result.returncode == 7:
                failure = "internal error (exit 7)"
            if failure is None and result.returncode not in ALLOWED_EXITS:
                failure = "unexpected exit %d" % result.returncode
        if failure is not None:
            per_format[fmt]["failures"] += 1
            failures.append({
                "iteration": iteration,
                "seed": entry_id,
                "format": fmt,
                "repair": repair,
                "strategy": strategy,
                "input": case_path,
                "failure": failure,
                "exit": None if result is None else result.returncode,
                "stderr": "" if result is None else result.stderr.decode("utf-8", "replace")[:2000],
            })
        elif os.path.exists(case_path):
            os.remove(case_path)
    report = {
        "schema_version": "1.0",
        "tool": "quirewise-fuzz",
        "seed": args.seed,
        "iterations": args.iterations,
        "formats": sorted(per_format),
        "summary": {
            "failures": len(failures),
            "crashes": sum(1 for f in failures if "crashed" in f["failure"] or "sanitizer" in f["failure"]),
            "timeouts": sum(1 for f in failures if "timeout" in f["failure"]),
            "p50_ms": round(percentile(durations, 0.50), 1),
            "p95_ms": round(percentile(durations, 0.95), 1),
            "max_ms": round(max(durations), 1),
            "exits": {str(key): value for key, value in exits.items()},
            "per_format": per_format,
        },
        "failures": failures,
    }
    report_path = args.report or os.path.join(args.workdir, "fuzz-report.json")
    os.makedirs(os.path.dirname(os.path.abspath(report_path)), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    print(
        "fuzz: %d iterations, %d failure(s), p95 %.1f ms -> %s"
        % (args.iterations, len(failures), report["summary"]["p95_ms"], report_path)
    )
    for failure in failures[:10]:
        print("  - %s: %s" % (failure["input"], failure["failure"]))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
