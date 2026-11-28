"""Optional external-oracle and builtin structural validators for Quirewise.

External oracles are development/CI only, pinned, offline and optional (plan
§12.6): when a tool is missing, the check is recorded as unavailable/skipped and
does not fail the run. Builtin validators always run and only use the Python
standard library, so corrupted output is still caught in every environment.

Usage from runner.py:

    runner = OracleRunner(package_dir, timeout=30)
    results = runner.validate("pdf", path)
    summary = runner.summary()
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import zipfile
import xml.etree.ElementTree as ET


# Known external validators. Only implemented invocations are listed; missing
# tools are reported as unavailable. Version pins belong in config/oracles.json.
_EXTERNAL_INVOCATIONS = {
    "python-docx": {
        "formats": ["docx"],
        "probe": ("python", "docx"),
        "command": ["python", "-c",
                    "import sys\nfrom docx import Document\n"
                    "doc = Document(sys.argv[1])\nassert doc.paragraphs is not None\n",
                    "{path}"],
    },
    "openpyxl": {
        "formats": ["xlsx"],
        "probe": ("python", "openpyxl"),
        "command": ["python", "-c",
                    "import sys\nfrom openpyxl import load_workbook\n"
                    "book = load_workbook(sys.argv[1], read_only=True)\n"
                    "assert book.sheetnames\n", "{path}"],
    },
    "python-pptx": {
        "formats": ["pptx"],
        "probe": ("python", "pptx"),
        "command": ["python", "-c",
                    "import sys\nfrom pptx import Presentation\n"
                    "deck = Presentation(sys.argv[1])\nassert deck.slides is not None\n",
                    "{path}"],
    },
    "lxml-html": {
        "formats": ["html"],
        "probe": ("python", "lxml"),
        "command": ["python", "-c",
                    "import sys\nfrom lxml import html\nhtml.parse(sys.argv[1])\n",
                    "{path}"],
    },
    "markdown": {
        "formats": ["md"],
        "probe": ("python", "markdown"),
        "command": ["python", "-c",
                    "import sys, markdown\n"
                    "markdown.markdown(open(sys.argv[1], encoding='utf-8').read())\n",
                    "{path}"],
    },
    "charset-normalizer": {
        "formats": ["txt"],
        "probe": ("python", "charset_normalizer"),
        "command": ["python", "-c",
                    "import sys\nfrom charset_normalizer import from_path\n"
                    "assert from_path(sys.argv[1]) is not None\n", "{path}"],
    },
    "ebooklib": {
        "formats": ["epub"],
        "probe": ("python", "ebooklib"),
        "command": ["python", "-c",
                    "import sys\nfrom ebooklib import epub\n"
                    "book = epub.read_epub(sys.argv[1])\nassert book.get_items()\n",
                    "{path}"],
    },
    "mobi-structural": {
        "formats": ["azw3"],
        "probe": ("python", "mobi"),
        "command": ["python", "-c",
                    "import sys\nfrom mobi.mobi_sectioner import Sectionizer\n"
                    "from mobi.mobi_header import MobiHeader\n"
                    "header = MobiHeader(Sectionizer(sys.argv[1]), 0)\n"
                    "assert header.version in (6, 8)\n"
                    "ml = header.getRawML()\nassert ml and b'<html' in ml.lower()\n",
                    "{path}"],
    },
    "mobi": {
        "formats": ["mobi", "azw3"],
        "probe": ("python", "mobi"),
        "command": ["python", "-c",
                    "import sys, os, mobi\n"
                    "out = mobi.extract(sys.argv[1])\n"
                    "assert isinstance(out, tuple) and len(out) >= 2\n"
                    "assert os.path.exists(out[1])\n",
                    "{path}"],
    },
    "pypdf": {
        "formats": ["pdf"],
        "probe": ("python", "pypdf"),
        "command": [
            "python",
            "-c",
            "import sys\nfrom pypdf import PdfReader\nreader = PdfReader(sys.argv[1])\n"
            "assert len(reader.pages) >= 1\n",
            "{path}",
        ],
    },
    "mutool": {
        "formats": ["pdf"],
        "probe": ("binary", "mutool"),
        "command": ["mutool", "info", "{path}"],
    },
    "qpdf": {
        "formats": ["pdf"],
        "probe": ("binary", "qpdf"),
        "command": ["qpdf", "--check", "{path}"],
    },
    "pdfinfo": {
        "formats": ["pdf"],
        "probe": ("binary", "pdfinfo"),
        "command": ["pdfinfo", "{path}"],
    },
    "epubcheck": {
        "formats": ["epub"],
        "probe": ("binary", "epubcheck"),
        "command": ["epubcheck", "{path}"],
    },
    "ebook-meta": {
        "formats": ["epub", "mobi", "azw3"],
        "probe": ("binary", "ebook-meta"),
        "command": ["ebook-meta", "{path}"],
    },
    "pandoc": {
        "formats": ["docx", "epub", "html", "md"],
        "probe": ("binary", "pandoc"),
        "command": ["pandoc", "-t", "plain", "{path}"],
    },
}

_FORMAT_READERS = {
    "docx": "docx",
    "epub": "epub",
    "html": "html",
    "md": "markdown",
}


class OracleRunner:
    def __init__(self, package_dir: str, timeout: int = 30) -> None:
        self.package_dir = package_dir
        self.timeout = timeout
        self.config = self._load_config()
        self.results = []
        self.available = {}
        self.versions = {}
        self._probe()

    # ------------------------------------------------------------ config --
    def _load_config(self) -> dict:
        path = os.path.join(self.package_dir, "config", "oracles.json")
        if not os.path.exists(path):
            return {"schema_version": "1.0", "oracles": []}
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)

    def _probe(self) -> None:
        for entry in self.config.get("oracles", []):
            name = entry.get("name")
            if not name or name not in _EXTERNAL_INVOCATIONS:
                continue
            spec = _EXTERNAL_INVOCATIONS[name]
            kind, probe = spec["probe"]
            ok = False
            if kind == "binary":
                ok = shutil.which(probe) is not None
            elif kind == "python":
                if shutil.which("python3") or shutil.which("python"):
                    try:
                        import importlib.util as util

                        ok = util.find_spec(probe) is not None
                    except Exception:  # noqa: BLE001 - optional oracle
                        ok = False
            self.available[name] = ok
            if ok:
                self.versions[name] = self._detect_version(name)

    def _detect_version(self, name: str) -> str:
        try:
            if name == "pypdf":
                import pypdf  # noqa: F401 - optional oracle

                return getattr(pypdf, "__version__", "unknown")
            if name == "mutool":
                result = subprocess.run(
                    ["mutool", "-v"], capture_output=True, timeout=10
                )
                text = (result.stdout or result.stderr).decode("utf-8", "replace")
                return text.strip().splitlines()[0] if text.strip() else "unknown"
            module = {
                "pypdf": "pypdf", "python-docx": "docx", "openpyxl": "openpyxl",
                "python-pptx": "pptx", "lxml-html": "lxml", "markdown": "markdown",
                "charset-normalizer": "charset_normalizer", "ebooklib": "ebooklib",
                "mobi": "mobi", "mobi-structural": "mobi",
            }.get(name)
            if module is not None:
                mod = __import__(module)
                return getattr(mod, "__version__", "unknown")
        except Exception:  # noqa: BLE001 - optional oracle
            return "unknown"
        return "unknown"

    # ------------------------------------------------------------ helpers --
    @staticmethod
    def _result(oracle: str, target: str, status: str, detail: str,
                case: str = "") -> dict:
        return {
            "oracle": oracle,
            "format": target,
            "case": case,
            "status": status,
            "detail": detail,
        }

    def _run_external(self, name: str, target: str, path: str, case: str = "") -> dict:
        spec = _EXTERNAL_INVOCATIONS[name]
        command = [part.replace("{path}", path) for part in spec["command"]]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                timeout=self.timeout,
            )
        except FileNotFoundError:
            return self._result(name, target, "unavailable", "command not found", case)
        except subprocess.TimeoutExpired:
            return self._result(name, target, "failed", "oracle timed out", case)
        if result.returncode == 0:
            return self._result(name, target, "passed", "accepted", case)
        detail = (result.stderr or result.stdout).decode("utf-8", "replace").strip()
        return self._result(name, target, "failed", detail[:300] or "rejected", case)

    # ----------------------------------------------------------- builtin --
    def _builtin(self, target: str, path: str, case: str = "") -> dict:
        with open(path, "rb") as handle:
            data = handle.read()
        try:
            if target in ("txt", "md", "html"):
                data.decode("utf-8")
                return self._result("builtin:text", target, "passed", "valid UTF-8", case)
            if target == "pdf":
                if not data.startswith(b"%PDF-"):
                    return self._result("builtin:pdf", target, "failed", "missing %PDF header", case)
                if b"startxref" not in data or b"%%EOF" not in data:
                    return self._result(
                        "builtin:pdf", target, "failed", "missing xref/trailer"
                    )
                return self._result("builtin:pdf", target, "passed", "xref and trailer present", case)
            if target in ("docx", "epub"):
                with zipfile.ZipFile(path) as archive:
                    bad = archive.testzip()
                    if bad is not None:
                        return self._result(
                            "builtin:zip", target, "failed", "CRC failure: %s" % bad
                        )
                    names = set(archive.namelist())
                    if target == "docx":
                        required = ("[Content_Types].xml", "word/document.xml")
                        missing = [name for name in required if name not in names]
                        if missing:
                            return self._result(
                                "builtin:docx", target, "failed", "missing %s" % missing
                            )
                        ET.fromstring(archive.read("word/document.xml"))
                        return self._result(
                            "builtin:docx", target, "passed", "package and document XML parse"
                        )
                    if "mimetype" not in names:
                        return self._result("builtin:epub", target, "failed", "missing mimetype", case)
                    if archive.read("mimetype").decode("ascii", "replace") != "application/epub+zip":
                        return self._result("builtin:epub", target, "failed", "wrong mimetype", case)
                    if "META-INF/container.xml" not in names:
                        return self._result(
                            "builtin:epub", target, "failed", "missing container.xml"
                        )
                    ET.fromstring(archive.read("META-INF/container.xml"))
                    chapters = [name for name in names if name.endswith((".xhtml", ".html"))]
                    if not chapters:
                        return self._result("builtin:epub", target, "failed", "no chapters", case)
                    for chapter in chapters:
                        ET.fromstring(archive.read(chapter))
                    return self._result(
                        "builtin:epub", target, "passed", "container and chapters parse"
                    )
            if target in ("mobi", "azw3"):
                if len(data) < 78 or data[60:64] != b"BOOK" or data[64:68] != b"MOBI":
                    return self._result("builtin:mobi", target, "failed", "not a PalmDB book", case)
                records = int.from_bytes(data[76:78], "big")
                if records == 0 or len(data) < 78 + records * 8:
                    return self._result("builtin:mobi", target, "failed", "truncated record table", case)
                return self._result(
                    "builtin:mobi", target, "passed", "PalmDB header and record table"
                )
            return self._result("builtin", target, "skipped", "no builtin validator", case)
        except Exception as exc:  # noqa: BLE001 - oracle diagnostics
            return self._result("builtin", target, "failed", "%s: %s" % (type(exc).__name__, exc), case)

    # ------------------------------------------------------------- public --
    def validate(self, target: str, path: str, case: str = "") -> list[dict]:
        results = [self._builtin(target, path, case)]
        external_ran = False
        for entry in self.config.get("oracles", []):
            name = entry.get("name")
            if not name or name not in _EXTERNAL_INVOCATIONS:
                continue
            if target not in entry.get("formats", []):
                continue
            if not self.available.get(name):
                results.append(self._result(name, target, "unavailable", "not installed", case))
                continue
            external_ran = True
            results.append(self._run_external(name, target, path, case))
        if not external_ran:
            results.append(
                self._result(
                    "external",
                    target,
                    "skipped",
                    "no pinned external oracle installed for this format",
                    case,
                )
            )
        self.results.extend(results)
        return results

    def summary(self) -> dict:
        available = sorted(name for name, ok in self.available.items() if ok)
        unavailable = sorted(name for name, ok in self.available.items() if not ok)
        statuses = {}
        for result in self.results:
            statuses[result["status"]] = statuses.get(result["status"], 0) + 1
        external_passed = {
            result["format"]
            for result in self.results
            if result["status"] == "passed"
            and not result["oracle"].startswith("builtin:")
            and result["oracle"] != "external"
        }
        skipped_cases = sorted(
            {
                result["case"]
                for result in self.results
                if result.get("case")
                and result["oracle"] == "external"
                and result["status"] == "skipped"
            }
        )
        return {
            "schema_version": "1.0",
            "oracle_available": bool(external_passed),
            "available": available,
            "unavailable": unavailable,
            "versions": self.versions,
            "certified_targets": sorted(external_passed),
            "skipped_cases": skipped_cases,
            "status_counts": statuses,
            "results": self.results,
        }
