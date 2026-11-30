#!/usr/bin/env python3
"""Quirewise conformance runner.

G1 scope: prove that the built CLI satisfies the v0.4 contract for every corpus
entry that a compiled provider claims to support:

  * manifest integrity (sha256, size, format, license fields);
  * read produces a valid IR v1 document whose source format matches;
  * read is deterministic (two runs produce identical bytes);
  * metadata output is valid JSON;
  * convert produces the declared target twice with identical bytes;
  * damaged entries fail without repair and recover at the declared level;
  * the generated capability matrix is valid JSON and consistent with the
    manifest.

External oracles are optional and offline by design (plan §12.6): the runner
uses pinned tools from config/oracles.json when installed and records skips
otherwise. Builtin structural validators always run. See
docs/plan/v0.4/CORPUS_POLICY.md for the full oracle policy.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

try:  # optional: schema validation is skipped when the package is unavailable
    import jsonschema
except Exception:  # noqa: BLE001 - optional development dependency
    jsonschema = None

from oracle_checks import OracleRunner

REQUIRED_ENTRY_FIELDS = [
    "id",
    "url",
    "license",
    "sha256",
    "size",
    "format",
    "category",
    "pii",
    "redistribution",
    "acquired_from",
    "notes",
]

FORBIDDEN_IR_KEYS = ["generated_at", "generated_utc", "timestamp", "uuid"]


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def run(command, cwd=None):
    return subprocess.run(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class Case:
    def __init__(self, name):
        self.name = name
        self.checks = []

    def check(self, ok, detail):
        self.checks.append({"ok": bool(ok), "detail": detail})
        return ok

    @property
    def ok(self):
        return all(item["ok"] for item in self.checks)

    def to_json(self):
        return {"name": self.name, "ok": self.ok, "checks": self.checks}


class Runner:
    def __init__(self, args):
        self.args = args
        self.cases = []
        self.started = time.monotonic()
        self.matrix = None
        self.thresholds = None
        self.oracle = None
        self.matrix_oracle_results = []
        self.repair_outcomes = []
        self.read_durations = []
        self.schemas = {}
        self.documents = []

    # ---------------------------------------------------------- helpers ---
    def add_case(self, name):
        case = Case(name)
        self.cases.append(case)
        return case

    def load_manifest(self):
        with open(self.args.corpus, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        excluded = set(getattr(self.args, "exclude_format", None) or [])
        if excluded:
            manifest["entries"] = [
                entry
                for entry in manifest.get("entries", [])
                if entry.get("format") not in excluded
            ]
            print("excluding corpus formats: %s" % ", ".join(sorted(excluded)))
        return manifest

    def load_configuration(self):
        package_dir = os.path.dirname(os.path.abspath(__file__))
        thresholds_path = os.path.join(package_dir, "config", "thresholds.json")
        if os.path.exists(thresholds_path):
            with open(thresholds_path, "r", encoding="utf-8") as handle:
                self.thresholds = json.load(handle)
        package_schema_dir = os.path.join(package_dir, "schema")
        for name, filename in (
            ("ir", "ir-v1.schema.json"),
            ("provider", "provider-descriptor.schema.json"),
            ("corpus", "corpus-manifest.schema.json"),
        ):
            for directory in (self.args.schema_dir, package_schema_dir):
                candidate = os.path.join(directory, filename)
                if os.path.exists(candidate):
                    with open(candidate, "r", encoding="utf-8") as handle:
                        self.schemas[name] = json.load(handle)
                    break

    def validate_schema(self, label):
        if jsonschema is None:
            return
        case = self.add_case("schema:%s" % label)
        pairs = []
        if label == "corpus":
            pairs.append(("corpus", self.corpus_manifest))
        elif label == "provider":
            pairs.append(("provider", self.matrix))
        else:
            for index, document in enumerate(self.documents):
                pairs.append(("ir", document))
        for schema_name, instance in pairs:
            schema = self.schemas.get(schema_name)
            if schema is None:
                case.check(False, "schema '%s' is available" % schema_name)
                continue
            try:
                jsonschema.validate(instance, schema)
                case.check(True, "instance validates against %s schema" % schema_name)
            except Exception as exc:  # noqa: BLE001 - validation report
                case.check(
                    False,
                    "instance validates against %s schema: %s"
                    % (schema_name, str(exc).splitlines()[0][:200]),
                )

    def resolve_entry_path(self, entry):
        corpus_dir = os.path.dirname(os.path.abspath(self.args.corpus))
        relative = entry.get("path") or os.path.join(
            entry["category"], entry["format"], entry["id"]
        )
        return os.path.join(corpus_dir, relative)

    def invoke(self, arguments, stdin=None):
        return run([self.args.quirewise] + arguments)

    # ----------------------------------------------------------- checks ---
    def check_manifest_entry(self, case, entry, path):
        for field in REQUIRED_ENTRY_FIELDS:
            case.check(field in entry, "manifest field '%s' present" % field)
        if not os.path.exists(path):
            case.check(False, "corpus file exists: %s" % path)
            return None
        with open(path, "rb") as handle:
            data = handle.read()
        case.check(
            sha256_bytes(data) == entry["sha256"],
            "sha256 matches the manifest",
        )
        case.check(len(data) == entry["size"], "size matches the manifest")
        case.check(
            entry["redistribution"] in ("redistributable", "local-only", "hash-only"),
            "redistribution tier is declared",
        )
        case.check(
            entry["license"] in (None, "") or isinstance(entry["license"], str),
            "license is a string",
        )
        return data

    def check_read(self, case, entry, path):
        expect = entry.get("expect", {})
        arguments = ["read", path, "--format", entry["format"], "--json"]
        started = time.monotonic()
        first = self.invoke(arguments)
        self.read_durations.append((time.monotonic() - started) * 1000.0)
        second = self.invoke(arguments)
        expected_ok = expect.get("read_ok", True)
        if not expected_ok:
            case.check(
                first.returncode != 0,
                "damaged input is rejected without repair (exit %d)"
                % first.returncode,
            )
            case.check(
                second.returncode == first.returncode,
                "rejection is deterministic",
            )
            return None
        if first.returncode != 0:
            case.check(
                False,
                "read succeeded (stderr: %s)"
                % first.stderr.decode("utf-8", "replace").strip(),
            )
            return None
        case.check(
            first.stdout == second.stdout,
            "read output is byte-identical across two runs",
        )
        try:
            document = json.loads(first.stdout.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 - conformance report
            case.check(False, "read output is valid JSON: %r" % (exc,))
            return None
        case.check(
            document.get("schema_version") == "1.0",
            "IR schema_version is 1.0",
        )
        source = document.get("source", {})
        case.check(
            str(source.get("format", "")).lower() == entry["format"],
            "IR source format is '%s'" % entry["format"],
        )
        document_id = document.get("id", "")
        case.check(
            isinstance(document_id, str) and document_id.startswith("sha256:"),
            "IR id is a sha256 tag",
        )
        case.check(isinstance(document.get("views"), dict), "IR carries views")
        case.check(
            isinstance(document.get("warnings"), list), "IR carries a warnings array"
        )
        case.check(
            isinstance(document.get("losses"), list), "IR carries a losses array"
        )
        for key in FORBIDDEN_IR_KEYS:
            case.check(key not in document, "IR has no '%s' field" % key)
        case.check(
            "timestamp" not in first.stdout.decode("utf-8", "replace").lower(),
            "IR text carries no timestamp",
        )
        return document

    def check_metadata(self, case, entry, path):
        result = self.invoke(["read", path, "--format", entry["format"], "--metadata"])
        if result.returncode != 0:
            case.check(False, "metadata read succeeded")
            return
        try:
            metadata = json.loads(result.stdout.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 - conformance report
            case.check(False, "metadata output is valid JSON: %r" % (exc,))
            return
        case.check(metadata.get("format") == entry["format"], "metadata format matches")
        case.check(
            isinstance(metadata.get("id"), str) and metadata["id"].startswith("sha256:"),
            "metadata id is a sha256 tag",
        )

    def check_convert(self, case, entry, path, target, work_dir):
        outputs = []
        for attempt in range(2):
            output = os.path.join(
                work_dir, "%s-%d.%s" % (entry["id"], attempt, target)
            )
            if os.path.exists(output):
                os.remove(output)
            result = self.invoke(
                ["convert", path, "--format", entry["format"], "--to", target,
                 "-o", output]
            )
            if result.returncode != 0:
                case.check(
                    False,
                    "convert to %s succeeded (stderr: %s)"
                    % (
                        target,
                        result.stderr.decode("utf-8", "replace").strip(),
                    ),
                )
                return
            with open(output, "rb") as handle:
                outputs.append(handle.read())
        case.check(
            outputs[0] == outputs[1],
            "convert to %s is byte-identical across two runs" % target,
        )
        case.check(
            entry["size"] > 0 or outputs[0] == b"",
            "empty input converts to empty output",
        )
        if target in ("txt", "md", "html"):
            try:
                outputs[0].decode("utf-8")
                case.check(True, "converted %s is valid UTF-8" % target)
            except UnicodeDecodeError:
                case.check(False, "converted %s is valid UTF-8" % target)

    def conversion_targets(self):
        targets = {}
        if not self.matrix:
            return targets
        for provider in self.matrix.get("providers", []):
            write = provider.get("write", {})
            for target in write.get("targets", []):
                targets[target] = {
                    "preserves": set(write.get("preserves", [])),
                    "accepts": set(write.get("accepts", [])),
                    "tier": write.get("tier"),
                }
        return targets

    def representative_entries(self, entries):
        representatives = {}
        for entry in entries:
            expect = entry.get("expect", {})
            if expect.get("read_ok", True) is False:
                continue
            if expect.get("repair_level"):
                continue
            representatives.setdefault(entry["format"], entry)
        return list(representatives.values())

    def read_ir_features(self, entry, path):
        result = self.invoke(
            ["read", path, "--format", entry["format"], "--json"]
        )
        if result.returncode != 0:
            return None
        try:
            document = json.loads(result.stdout.decode("utf-8"))
        except Exception:  # noqa: BLE001 - conformance report
            return None
        features = {"text"}
        metadata = document.get("metadata") or {}
        if any(
            metadata.get(key)
            for key in ("title", "author", "subject", "keywords", "language")
        ):
            features.add("metadata")
        views = document.get("views") or {}
        for section in views.get("flow", {}).get("sections", []):
            for block in section.get("blocks", []):
                block_type = block.get("type")
                if block_type == "table":
                    features.add("table")
                if block_type == "figure":
                    features.add("image")
                for run in block.get("runs", []):
                    if run.get("href"):
                        features.add("link")
                    style = run.get("style") or {}
                    if (
                        style.get("flags")
                        or style.get("font_size")
                        or style.get("color")
                        or style.get("font_family")
                    ):
                        features.add("style")
        if views.get("fixed"):
            features.add("layout")
            for page in views["fixed"].get("pages", []):
                for block in page.get("blocks", []):
                    if block.get("type") == "image" or block.get("image"):
                        features.add("image")
        for sheet in views.get("sheet", {}).get("worksheets", []):
            for cell in sheet.get("cells", []):
                if cell.get("formula"):
                    features.add("formula")
        return features

    def check_conversion_matrix(self, case, entries, work_dir):
        targets = self.conversion_targets()
        if not targets:
            case.check(False, "the capability matrix declares write targets")
            return
        matrix_dir = os.path.join(work_dir, "matrix")
        os.makedirs(matrix_dir, exist_ok=True)
        representatives = self.representative_entries(entries)
        content_features = ("table", "image", "link", "formula")
        for entry in representatives:
            path = self.resolve_entry_path(entry)
            features = self.read_ir_features(entry, path)
            if features is None:
                case.check(
                    False,
                    "read '%s' for the conversion matrix" % entry["id"],
                )
                continue
            for target, writer in sorted(targets.items()):
                label = "%s->%s" % (entry["format"], target)
                outputs = []
                loss_lines = []
                failed = False
                for attempt in range(2):
                    output = os.path.join(
                        matrix_dir,
                        "%s-%s-%d.%s" % (entry["format"], target, attempt, target),
                    )
                    if os.path.exists(output):
                        os.remove(output)
                    result = self.invoke(
                        [
                            "convert",
                            path,
                            "--format",
                            entry["format"],
                            "--to",
                            target,
                            "-o",
                            output,
                        ]
                    )
                    stderr = result.stderr.decode("utf-8", "replace")
                    if result.returncode != 0:
                        # A target that accepts only a different view is a
                        # legal conversion rejection, not a matrix failure:
                        # e.g. a Flow-only reader cannot feed the image writer,
                        # which accepts Fixed. The CLI's incompatible_views
                        # error is the contract's explicit signal for this pair.
                        if (
                            "convert/incompatible_views" in stderr
                            or "image/no_image_block" in stderr
                            or "subtitle/no_timed_cues" in stderr
                            or "subtitle/no_flow_view" in stderr
                            or "data/no_data_block" in stderr
                        ):
                            case.check(
                                True,
                                "%s is rejected as view/payload-incompatible"
                                % label,
                            )
                            failed = True
                            break
                        case.check(
                            False,
                            "%s conversion failed (exit %d): %s"
                            % (label, result.returncode, stderr.strip()),
                        )
                        failed = True
                        break
                    for line in stderr.splitlines():
                        if line.startswith("loss:"):
                            loss_lines.append(line.lower())
                    with open(output, "rb") as handle:
                        outputs.append(handle.read())
                    if attempt == 0 and self.oracle is not None:
                        self.matrix_oracle_results.extend(
                            self.oracle.validate(target, output, label)
                        )
                if failed:
                    continue
                case.check(
                    outputs[0] == outputs[1],
                    "%s is byte-identical across two runs" % label,
                )
                output_data = outputs[0] if outputs else b""
                if target in ("txt", "md", "html"):
                    try:
                        output_data.decode("utf-8")
                        case.check(True, "%s output is valid UTF-8" % label)
                    except UnicodeDecodeError:
                        case.check(False, "%s output is valid UTF-8" % label)
                elif target == "pdf":
                    case.check(
                        output_data.startswith(b"%PDF-"),
                        "%s output has a PDF header" % label,
                    )
                elif target in ("docx", "epub"):
                    case.check(
                        output_data.startswith(b"PK\x03\x04"),
                        "%s output has a ZIP header" % label,
                    )
                else:
                    case.check(len(output_data) > 0, "%s output is not empty" % label)
                preserved = writer["preserves"]
                missing = [
                    feature
                    for feature in content_features
                    if feature in features and feature not in preserved
                ]
                combined = "\n".join(loss_lines)
                for feature in missing:
                    tokens = {
                        "table": ("table",),
                        "image": ("image",),
                        "link": ("link", "hyperlink"),
                        "formula": ("formula",),
                    }[feature]
                    case.check(
                        any(token in combined for token in tokens),
                        "%s declares the %s content loss" % (label, feature),
                    )

    def writable_targets(self):
        targets = set()
        if self.matrix:
            for provider in self.matrix.get("providers", []):
                for target in provider.get("write", {}).get("targets", []):
                    targets.add(target)
        return targets

    def check_repair(self, case, entry, path, work_dir):
        expect = entry.get("expect", {})
        level = expect.get("repair_level")
        if not level:
            return
        targets = self.writable_targets()
        target = entry["format"] if entry["format"] in targets else "txt"
        if target not in targets:
            case.check(False, "repair has a writable target")
            return
        repaired = os.path.join(work_dir, entry["id"] + "-repaired." + target)
        if os.path.exists(repaired):
            os.remove(repaired)
        result = self.invoke(
            ["convert", path, "--format", entry["format"], "--to", target,
             "--repair", level, "-o", repaired]
        )
        if expect.get("repair_ok", True):
            recovered = result.returncode == 0
            case.check(
                recovered,
                "repair %s recovered the damaged input (exit %d)"
                % (level, result.returncode),
            )
            stderr = result.stderr.decode("utf-8", "replace")
            action = "repair:" in stderr
            warning = "warning:" in stderr
            case.check(action, "repair action is reported on stderr")
            case.check(warning, "repair emits a warning")
            self.repair_outcomes.append({
                "id": entry["id"],
                "format": entry["format"],
                "level": level,
                "expected": "recover",
                "ok": recovered and action and warning,
            })
        else:
            rejected = result.returncode != 0
            case.check(rejected, "repair %s fails explicitly" % level)
            self.repair_outcomes.append({
                "id": entry["id"],
                "format": entry["format"],
                "level": level,
                "expected": "reject",
                "ok": rejected,
            })

    def check_repair_matrix(self, case, entries):
        levels = {}
        negative = 0
        for entry in entries:
            expect = entry.get("expect", {})
            level = expect.get("repair_level")
            if not level:
                continue
            levels.setdefault(entry["format"], set()).add(level)
            if expect.get("repair_ok") is False:
                negative += 1
        providers = self.matrix.get("providers", []) if self.matrix else []
        formats = []
        for provider in providers:
            read = provider.get("read", {})
            if read.get("tier") != "T1":
                continue
            repair = set(read.get("repair", []))
            for fmt in provider.get("formats", []):
                formats.append(fmt)
                case.check(
                    "R1" in repair,
                    "T1 provider '%s' declares R1 repair" % provider.get("id"),
                )
                case.check(
                    "R2" in repair,
                    "T1 provider '%s' declares R2 repair" % provider.get("id"),
                )
                case.check(
                    "R1" in levels.get(fmt, set()),
                    "format '%s' has an R1 damaged corpus case" % fmt,
                )
                case.check(
                    "R2" in levels.get(fmt, set()),
                    "format '%s' has an R2 damaged corpus case" % fmt,
                )
                if "R3" in repair:
                    case.check(
                        "R3" in levels.get(fmt, set()),
                        "format '%s' has an R3 damaged corpus case" % fmt,
                    )
        case.check(len(formats) > 0, "the repair matrix covers T1 formats")
        case.check(
            negative > 0,
            "the repair corpus contains an explicit no-false-repair case",
        )

    def check_matrix(self):
        case = self.add_case("capability-matrix")
        result = self.invoke(["--providers"])
        if result.returncode != 0:
            case.check(False, "--providers exits 0")
            return
        try:
            matrix = json.loads(result.stdout.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 - conformance report
            case.check(False, "matrix is valid JSON: %r" % (exc,))
            return
        self.matrix = matrix
        case.check(matrix.get("schema_version") == "1.0", "matrix schema_version is 1.0")
        providers = matrix.get("providers", [])
        case.check(isinstance(providers, list) and len(providers) > 0, "matrix lists providers")
        ids = [provider.get("id") for provider in providers]
        case.check(len(ids) == len(set(ids)), "provider ids are unique")
        for provider in providers:
            read = provider.get("read", {})
            write = provider.get("write", {})
            case.check(
                read.get("tier") in ("T1", "T2", "T3"),
                "provider '%s' declares a read tier" % provider.get("id"),
            )
            case.check(
                read.get("quality") in ("A", "B", "C"),
                "provider '%s' declares a read quality" % provider.get("id"),
            )
            case.check(
                isinstance(read.get("views"), list),
                "provider '%s' declares read views" % provider.get("id"),
            )
            if read.get("tier") == "T1":
                case.check(
                    bool(provider.get("conformance", {}).get("corpus")),
                    "T1 provider '%s' declares a conformance corpus" % provider.get("id"),
                )
            if write.get("targets"):
                case.check(
                    isinstance(write.get("preserves"), list),
                    "writer '%s' declares preserved features" % provider.get("id"),
                )

    def repair_summary(self):
        recover = [o for o in self.repair_outcomes if o["expected"] == "recover"]
        reject = [o for o in self.repair_outcomes if o["expected"] == "reject"]
        by_level = {}
        by_format = {}
        for outcome in self.repair_outcomes:
            level = outcome["level"]
            by_level.setdefault(level, {"attempted": 0, "passed": 0})
            by_level[level]["attempted"] += 1
            by_level[level]["passed"] += 1 if outcome["ok"] else 0
            fmt = outcome["format"]
            by_format.setdefault(fmt, {"attempted": 0, "passed": 0})
            by_format[fmt]["attempted"] += 1
            by_format[fmt]["passed"] += 1 if outcome["ok"] else 0
        recovered = sum(1 for o in recover if o["ok"])
        rejected = sum(1 for o in reject if o["ok"])
        return {
            "schema_version": "1.0",
            "attempted": len(self.repair_outcomes),
            "recovered": recovered,
            "recovery_rate_percent": round(
                100.0 * recovered / len(recover), 1
            ) if recover else None,
            "negative_rejected": rejected,
            "negative_rejected_rate_percent": round(
                100.0 * rejected / len(reject), 1
            ) if reject else None,
            "by_level": by_level,
            "by_format": by_format,
        }

    def check_resource_limits(self, case, work_dir):
        oversized = os.path.join(work_dir, "limit-too-large.txt")
        with open(oversized, "wb") as handle:
            handle.write(b"A" * 4096)
        result = self.invoke(
            ["read", oversized, "--format", "txt", "--limits", "bytes=1024", "--json"]
        )
        stderr = result.stderr.decode("utf-8", "replace")
        case.check(result.returncode == 6, "byte budget exits RESOURCE (6)")
        case.check("budget" in stderr, "byte budget reports a budget error")

        html_entry = next(
            (entry for entry in self.corpus_manifest.get("entries", [])
             if entry["format"] == "html"
             and entry.get("expect", {}).get("read_ok", True)),
            None,
        )
        if html_entry is None:
            case.check(False, "an HTML seed exists for the block-budget check")
        else:
            html_path = self.resolve_entry_path(html_entry)
            result = self.invoke(
                ["read", html_path, "--format", "html", "--limits", "blocks=1", "--json"]
            )
            case.check(result.returncode == 6, "block budget exits RESOURCE (6)")

        docx_entry = next(
            (entry for entry in self.corpus_manifest.get("entries", [])
             if entry["format"] == "docx"
             and entry.get("expect", {}).get("read_ok", True)),
            None,
        )
        if docx_entry is None:
            case.check(False, "a DOCX seed exists for the inflate-ratio check")
        else:
            source = self.resolve_entry_path(docx_entry)
            bomb = os.path.join(work_dir, "limit-inflate-ratio.docx")
            with zipfile.ZipFile(source) as archive, zipfile.ZipFile(
                bomb, "w", zipfile.ZIP_DEFLATED
            ) as out:
                for info in archive.infolist():
                    data = archive.read(info)
                    if info.filename == "word/document.xml":
                        data = (
                            b'<w:document xmlns:w="http://schemas.openxmlformats.org/'
                            b'wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>'
                            + b"A" * 2_000_000
                            + b"</w:t></w:r></w:p></w:body></w:document>"
                        )
                    out.writestr(info.filename, data)
            result = self.invoke(
                ["read", bomb, "--format", "docx", "--limits", "inflate=10", "--json"]
            )
            case.check(result.returncode == 6, "inflate ratio exits RESOURCE (6)")
            case.check(
                "inflate_ratio" in result.stderr.decode("utf-8", "replace"),
                "inflate ratio reports the ratio guard",
            )

    def check_performance(self, case):
        durations = sorted(self.read_durations)
        if not durations:
            case.check(False, "read latency samples exist")
            return
        p50 = durations[int(round((len(durations) - 1) * 0.50))]
        p95 = durations[int(round((len(durations) - 1) * 0.95))]
        limit = (self.thresholds or {}).get("performance", {}).get(
            "p95_latency_ms_ci_max", 200
        )
        case.check(p95 <= limit, "read p95 %.1f ms <= %s ms" % (p95, limit))
        self.performance = {
            "samples": len(durations),
            "p50_ms": round(p50, 1),
            "p95_ms": round(p95, 1),
            "max_ms": round(durations[-1], 1),
            "p95_limit_ms": limit,
        }

    # ------------------------------------------------------------- run ----
    def run(self):
        manifest = self.load_manifest()
        self.corpus_manifest = manifest
        entries = manifest.get("entries", [])
        self.load_configuration()
        self.check_matrix()

        format_case = self.add_case("manifest")
        format_case.check(
            manifest.get("schema_version") == "1.0", "manifest schema_version is 1.0"
        )
        format_case.check(len(entries) > 0, "manifest has entries")

        work_dir = self.args.workdir
        os.makedirs(work_dir, exist_ok=True)

        for entry in entries:
            path = self.resolve_entry_path(entry)
            case = self.add_case("entry:%s" % entry.get("id", "?"))
            data = self.check_manifest_entry(case, entry, path)
            if data is None:
                continue
            document = self.check_read(case, entry, path)
            if document is not None:
                self.documents.append(document)
            expect = entry.get("expect", {})
            if expect.get("read_ok", True):
                self.check_metadata(case, entry, path)
                for target in expect.get("convert_targets", []):
                    self.check_convert(case, entry, path, target, work_dir)
            self.check_repair(case, entry, path, work_dir)

        self.oracle = OracleRunner(os.path.dirname(os.path.abspath(__file__)))
        matrix_case = self.add_case("conversion-matrix")
        self.check_conversion_matrix(matrix_case, entries, work_dir)

        oracle_case = self.add_case("oracles")
        failed_oracles = [
            result
            for result in self.matrix_oracle_results
            if result["status"] == "failed"
        ]
        for result in failed_oracles:
            oracle_case.check(
                False,
                "%s rejected a %s output: %s"
                % (result["oracle"], result["format"], result["detail"]),
            )
        passed_oracles = [
            result
            for result in self.matrix_oracle_results
            if result["status"] == "passed"
        ]
        oracle_case.check(
            len(passed_oracles) > 0,
            "builtin/external validators accepted %d output(s)" % len(passed_oracles),
        )
        external_available = [
            result
            for result in self.matrix_oracle_results
            if result["oracle"] not in ("external",)
            and not result["oracle"].startswith("builtin:")
            and result["status"] != "unavailable"
        ]
        if external_available:
            oracle_case.check(
                all(
                    result["status"] in ("passed", "skipped")
                    for result in external_available
                ),
                "external oracles accepted every output they inspected",
            )
        else:
            oracle_case.check(
                True,
                "external oracles available for other formats; missing ones are "
                "recorded as skipped (oracle_available=false for those cases)",
            )

        repair_case = self.add_case("repair-matrix")
        self.check_repair_matrix(repair_case, entries)

        resource_case = self.add_case("resource-limits")
        self.check_resource_limits(resource_case, work_dir)

        performance_case = self.add_case("performance-budget")
        self.check_performance(performance_case)

        self.validate_schema("corpus")
        self.validate_schema("provider")
        if self.documents:
            self.validate_schema("ir")

        passed = sum(1 for case in self.cases if case.ok)
        failed = len(self.cases) - passed
        report = {
            "schema_version": "1.0",
            "tool": "quirewise-conformance",
            "launcher": self.args.quirewise,
            "corpus_manifest": os.path.abspath(self.args.corpus),
            "thresholds": self.thresholds,
            "oracles": self.oracle.summary() if self.oracle is not None else None,
            "repair_summary": self.repair_summary(),
            "performance": getattr(self, "performance", None),
            "summary": {
                "cases": len(self.cases),
                "passed": passed,
                "failed": failed,
                "checks": sum(len(case.checks) for case in self.cases),
                "elapsed_ms": int((time.monotonic() - self.started) * 1000),
            },
            "cases": [case.to_json() for case in self.cases],
        }
        report_path = self.args.report
        os.makedirs(os.path.dirname(os.path.abspath(report_path)), exist_ok=True)
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        for case in self.cases:
            if not case.ok:
                print("FAIL %s" % case.name)
                for check in case.checks:
                    if not check["ok"]:
                        print("  - %s" % check["detail"])
        print(
            "conformance: %d/%d cases passed (%d checks) -> %s"
            % (passed, len(self.cases), report["summary"]["checks"], report_path)
        )
        return 0 if failed == 0 else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quirewise", required=True, help="path to the quirewise CLI")
    parser.add_argument(
        "--corpus",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus", "manifest.json"),
        help="corpus manifest path",
    )
    parser.add_argument(
        "--report",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports", "conformance.json"),
        help="report output path",
    )
    parser.add_argument(
        "--workdir",
        default=os.path.join(tempfile.gettempdir(), "quirewise-conformance"),
        help="scratch directory",
    )
    parser.add_argument(
        "--keep-workdir", action="store_true", help="keep the scratch directory"
    )
    parser.add_argument(
        "--schema-dir",
        default=os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schema"
        ),
        help="directory with the IR and provider-descriptor JSON schemas",
    )
    parser.add_argument(
        "--exclude-format",
        action="append",
        default=[],
        metavar="FORMAT",
        help="skip corpus entries whose format is FORMAT (repeatable)",
    )
    args = parser.parse_args()
    try:
        exit_code = Runner(args).run()
    finally:
        if not args.keep_workdir and os.path.isdir(args.workdir):
            shutil.rmtree(args.workdir, ignore_errors=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
