#!/usr/bin/env python3
"""Deterministic synthetic corpus generator for the G6 corpus-hardening gate.

The generator derives readable documents from the committed synthetic fixtures
(and a small independent PDF writer) and writes them under corpus/generated.
Generated files and the merged manifest are repository-ignored: they are
recreated from the committed generator + seed, and PROVENANCE.json records the
exact inputs. This keeps the repository small while allowing 2k+ CI entries.

Usage:
    python tools/generate_corpus.py --count-per-format 166 --seed 2026
    python tools/generate_corpus.py --quirewise ... --count-per-format 20  # sample check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE = os.path.dirname(HERE)
CORPUS = os.path.join(PACKAGE, "corpus")
DEFAULT_MANIFEST = os.path.join(CORPUS, "manifest.json")
DEFAULT_OUTPUT = os.path.join(CORPUS, "generated")
DEFAULT_MERGED = os.path.join(CORPUS, "manifest.generated.json")

ZIP_FORMATS = {
    "docx": (".docx", "word/document.xml"),
    "odt": (".odt", "content.xml"),
    "pptx": (".pptx", "ppt/slides/slide1.xml"),
    "odp": (".odp", "content.xml"),
    "xlsx": (".xlsx", "xl/sharedStrings.xml"),
    "ods": (".ods", "content.xml"),
    "epub": (".epub", None),
}
TEXT_FORMATS = {"txt", "html", "md", "fb2"}
PDF_FORMAT = "pdf"
ALL_FORMATS = ["txt", "html", "md", "pdf", "docx", "odt", "pptx", "odp",
               "xlsx", "ods", "epub", "fb2"]


def xml_escape(text):
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def sentence(rng, index):
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot",
             "golf", "hotel", "india", "juliet", "kilo", "lima", "mike",
             "november", "oscar", "papa", "quebec", "romeo", "sierra",
             "tango", "uniform", "victor", "whiskey", "xray", "yankee",
             "zulu", "éclair", "naïve", "日本語", "中文"]
    chosen = [rng.choice(words) for _ in range(rng.randrange(4, 12))]
    return "Generated entry %d: %s." % (index, " ".join(chosen))


def paragraph_html(rng, index):
    return "<p>%s</p>" % xml_escape(sentence(rng, index))


def generate_txt(rng, index):
    lines = [sentence(rng, index)]
    for _ in range(rng.randrange(2, 8)):
        lines.append(" ".join(sentence(rng, index + i) for i in range(1, 3)))
    return ("\n".join(lines) + "\n").encode("utf-8")


def generate_html(rng, index):
    body = [
        "<h1>Generated document %d</h1>" % index,
        paragraph_html(rng, index),
        "<ul><li>%s</li><li>%s</li></ul>" % (
            xml_escape(sentence(rng, index + 1)),
            xml_escape(sentence(rng, index + 2))),
        "<table><tr><th>Key</th><th>Value</th></tr><tr><td>%s</td><td>%d</td></tr></table>" % (
            xml_escape(sentence(rng, index + 3)), index),
        '<p><a href="https://example.org/%d">link %d</a></p>' % (index, index),
    ]
    return ("<!doctype html><html><head><title>Generated %d</title></head>"
            "<body>%s</body></html>" % (index, "".join(body))).encode("utf-8")


def generate_md(rng, index):
    return ("# Generated document %d\n\n%s\n\n- %s\n- %s\n\n"
            "| Key | Value |\n| --- | --- |\n| %s | %d |\n\n"
            "[link %d](https://example.org/%d)\n" % (
                index, sentence(rng, index), sentence(rng, index + 1),
                sentence(rng, index + 2), sentence(rng, index + 3), index,
                index, index)).encode("utf-8")


def generate_fb2(rng, index):
    paragraphs = "".join(
        "<p>%s</p>" % xml_escape(sentence(rng, index + offset))
        for offset in range(rng.randrange(2, 6)))
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            "<FictionBook xmlns=\"http://www.gribuser.ru/xml/fictionbook/2.0\">"
            "<description><title-info><book-title>Generated %d</book-title>"
            "</title-info></description><body><section>%s</section></body>"
            "</FictionBook>" % (index, paragraphs)).encode("utf-8")


def generate_pdf(rng, index):
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}

    def obj(number, body):
        offsets[number] = len(out)
        out.extend(("%d 0 obj\n" % number).encode())
        out.extend(body)
        out.extend(b"\nendobj\n")

    page_count = rng.randrange(1, 4)
    content_numbers = []
    page_numbers = []
    next_number = 3
    for page in range(page_count):
        text = "Generated PDF %d page %d: %s" % (
            index, page + 1, sentence(rng, index + page).replace("(", "").replace(")", ""))
        stream = ("BT /F1 18 Tf 72 %d Td (%s) Tj ET\n" % (720 - page * 24, text)).encode("utf-8")
        content_number = next_number
        next_number += 1
        obj(content_number, b"<< /Length " + str(len(stream)).encode()
            + b" >>\nstream\n" + stream + b"endstream")
        page_number = next_number
        next_number += 1
        obj(page_number,
            ("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
             "/Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>"
             % (next_number, content_number)).encode())
        content_numbers.append(content_number)
        page_numbers.append(page_number)
    font_number = next_number
    obj(font_number,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
        b"/Encoding /WinAnsiEncoding >>")
    obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    obj(2,
        ("<< /Type /Pages /Kids [%s] /Count %d >>" % (
            " ".join("%d 0 R" % number for number in page_numbers),
            page_count)).encode())
    obj(font_number + 1,
        ("<< /Title (Generated %d) /Creator (quirewise-corpus-generator) >>"
         % index).encode())
    info = font_number + 1
    xref = len(out)
    out.extend(("xref\n0 %d\n0000000000 65535 f \n" % (info + 1)).encode())
    for number in range(1, info + 1):
        out.extend(("%010d 00000 n \n" % offsets[number]).encode())
    out.extend(("trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\n"
                "startxref\n%d\n%%%%EOF\n" % (info + 1, info, xref)).encode())
    return bytes(out)


def read_base_manifest(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def base_entry(manifest, fmt):
    for entry in manifest.get("entries", []):
        if entry.get("format") != fmt:
            continue
        if not entry.get("expect", {}).get("read_ok", True):
            continue
        if entry.get("path"):
            return entry
    return None


def insert_text(fmt, name, data, rng, index):
    text = xml_escape(sentence(rng, index))
    if fmt == "docx":
        insertion = ("<w:p><w:r><w:t xml:space=\"preserve\">%s</w:t></w:r></w:p>"
                     % text).encode("utf-8")
        if b"</w:body>" in data:
            return data.replace(b"</w:body>", insertion + b"</w:body>", 1)
    elif fmt == "pptx":
        insertion = ("<a:p><a:r><a:t>%s</a:t></a:r></a:p>" % text).encode("utf-8")
        if b"</p:txBody>" in data:
            return data.replace(b"</p:txBody>", insertion + b"</p:txBody>", 1)
    elif fmt == "xlsx":
        insertion = ("<si><t>%s</t></si>" % text).encode("utf-8")
        if b"</sst>" in data:
            return data.replace(b"</sst>", insertion + b"</sst>", 1)
    elif fmt in ("odt", "odp", "ods"):
        insertion = ("<text:p>%s</text:p>" % text).encode("utf-8")
        if fmt == "odt" and b"</office:text>" in data:
            return data.replace(b"</office:text>", insertion + b"</office:text>", 1)
        if b"</draw:page>" in data:
            return data.replace(b"</draw:page>", insertion + b"</draw:page>", 1)
        if b"</office:text>" in data:
            return data.replace(b"</office:text>", insertion + b"</office:text>", 1)
    elif fmt == "epub":
        insertion = ("<p>%s</p>" % text).encode("utf-8")
        if b"</body>" in data:
            return data.replace(b"</body>", insertion + b"</body>", 1)
    return data


def repack_zip(source, target, fmt, rng, index):
    with zipfile.ZipFile(source) as archive:
        names = archive.namelist()
        main = None
        for candidate in ZIP_FORMATS[fmt]:
            pass
        candidates = [name for name in names if name.endswith((".xml", ".xhtml", ".html"))]
        if fmt == "epub":
            candidates = [name for name in candidates if name.endswith((".xhtml", ".html"))]
        if candidates:
            main = candidates[0]
        entries = []
        for info in archive.infolist():
            data = archive.read(info)
            if info.filename == main:
                data = insert_text(fmt, info.filename, data, rng, index)
            entries.append((info.filename, data))
        if rng.random() < 0.5:
            entries.reverse()
        # Keep mimetype first for ODF/EPUB.
        if fmt in ("odt", "odp", "ods", "epub"):
            entries.sort(key=lambda item: 0 if item[0] == "mimetype" else 1)
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as out:
            for name, data in entries:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.external_attr = 0o600 << 16
                info.compress_type = (
                    zipfile.ZIP_STORED if name == "mimetype"
                    else zipfile.ZIP_DEFLATED)
                out.writestr(info, data)


def build_entry(fmt, index, rng, manifest, base_dir, output, merged_dir):
    base = base_entry(manifest, fmt)
    ext = {"txt": ".txt", "html": ".html", "md": ".md", "pdf": ".pdf",
           "fb2": ".fb2"}.get(fmt)
    if ext is None:
        ext = ZIP_FORMATS[fmt][0]
    entry_id = "gen-%s-%04d" % (fmt, index)
    directory = os.path.join(output, "ci", fmt)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, entry_id + ext)
    if fmt == "txt":
        data = generate_txt(rng, index)
        with open(path, "wb") as handle:
            handle.write(data)
    elif fmt == "html":
        data = generate_html(rng, index)
        with open(path, "wb") as handle:
            handle.write(data)
    elif fmt == "md":
        data = generate_md(rng, index)
        with open(path, "wb") as handle:
            handle.write(data)
    elif fmt == "fb2":
        data = generate_fb2(rng, index)
        with open(path, "wb") as handle:
            handle.write(data)
    elif fmt == "pdf":
        data = generate_pdf(rng, index)
        with open(path, "wb") as handle:
            handle.write(data)
    elif fmt in ZIP_FORMATS:
        if base is None:
            return None
        repack_zip(os.path.join(base_dir, base["path"]), path, fmt, rng, index)
    else:
        return None
    with open(path, "rb") as handle:
        data = handle.read()
    relative = os.path.relpath(path, merged_dir).replace(os.sep, "/")
    return {
        "id": entry_id,
        "url": "",
        "license": "CC0-1.0",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "format": fmt,
        "category": "synthetic",
        "pii": False,
        "redistribution": "redistributable",
        "acquired_from": "synthetic-generator",
        "notes": "generated by tools/generate_corpus.py seed=%d base=%s"
                 % (rng.randrange(1 << 30), base["id"] if base else "none"),
        "path": relative,
        "expect": {"read_ok": True, "convert_targets": []},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=DEFAULT_MANIFEST)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--merged-manifest", default=DEFAULT_MERGED)
    parser.add_argument("--count-per-format", type=int, default=166)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--quirewise", default=None,
                        help="optional CLI used to sample-check generated files")
    parser.add_argument("--sample", type=int, default=2,
                        help="generated files checked per format")
    args = parser.parse_args()

    base_manifest = read_base_manifest(args.manifest)
    base_dir = os.path.dirname(os.path.abspath(args.manifest))
    if os.path.exists(args.output):
        shutil.rmtree(args.output)
    os.makedirs(args.output, exist_ok=True)

    generated = []
    for fmt in ALL_FORMATS:
        rng = random.Random("%s-%d" % (fmt, args.seed))
        for index in range(1, args.count_per_format + 1):
            entry = build_entry(fmt, index, rng, base_manifest, base_dir, args.output, os.path.dirname(os.path.abspath(args.merged_manifest)))
            if entry is not None:
                generated.append(entry)
        print("generated", fmt, args.count_per_format)

    base_entries = [entry for entry in base_manifest.get("entries", [])]
    # Make base paths absolute relative to the committed manifest directory.
    for entry in base_entries:
        if entry.get("path") and not os.path.isabs(entry["path"]):
            entry["path"] = os.path.join(base_dir, entry["path"])
    merged = {
        "schema_version": base_manifest.get("schema_version", "1.0"),
        "entries": base_entries + generated,
    }
    with open(args.merged_manifest, "w", encoding="utf-8") as handle:
        json.dump(merged, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    provenance = {
        "schema_version": "1.0",
        "generator": "tools/generate_corpus.py",
        "seed": args.seed,
        "count_per_format": args.count_per_format,
        "base_manifest_sha256": hashlib.sha256(
            open(args.manifest, "rb").read()).hexdigest(),
        "base_entries": len(base_entries),
        "generated_entries": len(generated),
        "license": "CC0-1.0 (generated files are synthetic and redistributable)",
        "notes": "Generated files are ignored by git; regenerate with the same seed.",
    }
    provenance_path = os.path.join(args.output, "PROVENANCE.json")
    with open(provenance_path, "w", encoding="utf-8") as handle:
        json.dump(provenance, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    failures = 0
    if args.quirewise and args.sample > 0:
        for fmt in ALL_FORMATS:
            samples = [entry for entry in generated if entry["format"] == fmt][: args.sample]
            for entry in samples:
                entry_path = os.path.normpath(
                    os.path.join(os.path.dirname(args.merged_manifest), entry["path"]))
                result = subprocess.run(
                    [args.quirewise, "read", entry_path, "--format", fmt, "--json"],
                    capture_output=True)
                if result.returncode != 0:
                    failures += 1
                    print("sample failed", fmt, entry["id"], result.returncode,
                          result.stderr.decode("utf-8", "replace")[:200])
    print("generated %d entries -> %s" % (len(generated), args.merged_manifest))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
