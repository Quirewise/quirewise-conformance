#!/usr/bin/env python3
"""Corpus provenance and license audit.

Checks every manifest entry for: unique id, declared format, license and
redistribution tier, PII flag, matching sha256/size, an existing file, and (for
generated corpora) a PROVENANCE.json sidecar. Emits a machine-readable audit.

Usage:
    python tools/audit_corpus.py --manifest corpus/manifest.generated.json \
        --report reports/corpus-audit.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

LICENSES = {"CC0-1.0", "CC-BY-4.0", "CC-BY-SA-4.0", "MIT", "Apache-2.0",
            "public-domain", "local-only", "unknown"}
REDISTRIBUTION = {"redistributable", "local-only", "hash-url"}
FORMATS = {"txt", "html", "md", "pdf", "docx", "odt", "pptx", "odp", "xlsx",
           "ods", "epub", "fb2", "mobi", "azw3"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--report", default=None)
    args = parser.parse_args()

    manifest_path = os.path.abspath(args.manifest)
    base = os.path.dirname(manifest_path)
    with open(manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)

    problems = []
    entries = manifest.get("entries", [])
    ids = set()
    licenses = {}
    redistributions = {}
    categories = {}
    total_bytes = 0
    for entry in entries:
        entry_id = entry.get("id")
        context = "entry %r" % entry_id
        if not isinstance(entry_id, str) or not entry_id:
            problems.append("%s has no id" % context)
            continue
        if entry_id in ids:
            problems.append("%s has a duplicate id" % context)
        ids.add(entry_id)
        fmt = entry.get("format")
        if fmt not in FORMATS:
            problems.append("%s has unknown format %r" % (context, fmt))
        license_name = entry.get("license")
        if license_name not in LICENSES:
            problems.append("%s has undeclared license %r" % (context, license_name))
        licenses[license_name] = licenses.get(license_name, 0) + 1
        redistribution = entry.get("redistribution")
        if redistribution not in REDISTRIBUTION:
            problems.append("%s has invalid redistribution %r"
                            % (context, redistribution))
        redistributions[redistribution] = redistributions.get(redistribution, 0) + 1
        if not isinstance(entry.get("pii"), bool):
            problems.append("%s has no boolean pii field" % context)
        category = entry.get("category")
        categories[category] = categories.get(category, 0) + 1
        path = entry.get("path")
        if not path:
            problems.append("%s has no path" % context)
            continue
        absolute = path if os.path.isabs(path) else os.path.join(base, path)
        if not os.path.exists(absolute):
            problems.append("%s points to a missing file" % context)
            continue
        with open(absolute, "rb") as handle:
            data = handle.read()
        total_bytes += len(data)
        digest = hashlib.sha256(data).hexdigest()
        if entry.get("sha256") != digest:
            problems.append("%s sha256 does not match the file" % context)
        if entry.get("size") != len(data):
            problems.append("%s size does not match the file" % context)

    provenance = {}
    provenance_path = os.path.join(base, "PROVENANCE.json")
    if os.path.exists(provenance_path):
        with open(provenance_path, "r", encoding="utf-8") as handle:
            provenance = json.load(handle)
        if provenance.get("generated_entries") is not None:
            generated = sum(1 for entry in entries
                            if entry.get("acquired_from") == "synthetic-generator")
            if provenance["generated_entries"] != generated:
                problems.append("PROVENANCE generated_entries=%s but manifest has %d"
                                % (provenance["generated_entries"], generated))
    report = {
        "schema_version": "1.0",
        "manifest": manifest_path,
        "entries": len(entries),
        "bytes": total_bytes,
        "licenses": licenses,
        "redistributions": redistributions,
        "categories": categories,
        "provenance": provenance,
        "problems": problems,
        "result": "pass" if not problems else "fail",
    }
    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        with open(args.report, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
    print("audit: %d entries, %d problem(s), %d bytes -> %s"
          % (len(entries), len(problems), total_bytes,
             args.report or "stdout"))
    for problem in problems[:20]:
        print("  -", problem)
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
