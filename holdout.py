#!/usr/bin/env python3
"""Private holdout evaluation wrapper (CORPUS_POLICY §6).

Runs the normal conformance runner against a private holdout manifest and
publishes only aggregate metrics: no case names, entry ids, file paths, hashes
or per-entry details appear in the aggregate report. The detailed report is
written to a temporary file and deleted before exit.

Usage:
    python holdout.py --quirewise path/to/quirewise.exe \
        --manifest /private/holdout/manifest.json \
        --report reports/holdout-aggregate.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

DEFAULT_REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "reports", "holdout-aggregate.json")
PASS_THRESHOLD = 100.0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quirewise", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--report", default=DEFAULT_REPORT)
    parser.add_argument("--workdir", default=None)
    parser.add_argument("--schema-dir", default=os.path.abspath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs",
        "plan", "v0.4", "schema")))
    args = parser.parse_args()

    if not os.path.exists(args.manifest):
        print("holdout: manifest not found: %s" % args.manifest, file=sys.stderr)
        return 2
    workdir = args.workdir or tempfile.mkdtemp(prefix="quirewise-holdout-")
    details = os.path.join(workdir, "holdout-details.json")
    runner = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runner.py")
    result = subprocess.run(
        [sys.executable, runner, "--quirewise", args.quirewise,
         "--corpus", args.manifest, "--report", details,
         "--workdir", os.path.join(workdir, "scratch"),
         "--schema-dir", args.schema_dir],
        capture_output=True,
    )
    if not os.path.exists(details):
        print("holdout: runner produced no report", file=sys.stderr)
        print(result.stderr.decode("utf-8", "replace")[:2000], file=sys.stderr)
        return 1
    with open(details, "r", encoding="utf-8") as handle:
        report = json.load(handle)
    cases = report.get("cases", [])
    passed = sum(1 for case in cases if case.get("ok"))
    total = len(cases)
    failed = total - passed
    checks = sum(len(case.get("checks", [])) for case in cases)
    failed_checks = sum(
        1 for case in cases for check in case.get("checks", [])
        if not check.get("ok")
    )
    pass_rate = round(100.0 * passed / total, 2) if total else 0.0
    aggregate = {
        "schema_version": "1.0",
        "tool": "quirewise-holdout",
        "holdout": True,
        "details": "withheld",
        "cases": total,
        "checks": checks,
        "passed": passed,
        "failed": failed,
        "failed_checks": failed_checks,
        "pass_rate_percent": pass_rate,
        "required_pass_rate_percent": PASS_THRESHOLD,
        "result": "pass" if failed == 0 and pass_rate >= PASS_THRESHOLD else "fail",
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
    with open(args.report, "w", encoding="utf-8") as handle:
        json.dump(aggregate, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    try:
        os.remove(details)
    except OSError:
        pass
    print("holdout: %d/%d cases passed (%.2f%%), details withheld -> %s"
          % (passed, total, pass_rate, args.report))
    return 0 if aggregate["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
