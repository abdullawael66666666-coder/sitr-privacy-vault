"""File reading/writing for sanitize/restore.

Text formats are handled natively. DOCX is a zip of XML: text nodes are
sanitized in place so the document stays a valid DOCX. PDF needs the
optional `pypdf` extra and produces sanitized plain text (layout is not
preserved) — that limitation is stated, never hidden.
"""
from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

TEXT_SUFFIXES = {".txt", ".md", ".csv", ".tsv", ".json", ".log", ".xml", ".html", ".htm"}
_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


class FileError_(Exception):
    pass


def read_text(path: str | Path) -> str:
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix in TEXT_SUFFIXES:
        return p.read_text(encoding="utf-8", errors="strict")
    if suffix == ".docx":
        return _docx_text(p.read_bytes())
    if suffix == ".pdf":
        return _pdf_text(p.read_bytes())
    raise FileError_(f"Unsupported file type: {suffix or '(none)'}. Supported: "
                     + ", ".join(sorted(TEXT_SUFFIXES)) + ", .docx, .pdf (optional extra).")


def _docx_text(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            xml = z.read("word/document.xml")
    except (zipfile.BadZipFile, KeyError) as exc:
        raise FileError_("Not a valid DOCX file.") from exc
    root = ET.fromstring(xml)
    paragraphs = []
    for para in root.iter(_W + "p"):
        paragraphs.append("".join(node.text or "" for node in para.iter(_W + "t")))
    return "\n".join(paragraphs)


def sanitize_docx(data: bytes, transform) -> bytes:
    """Apply transform(text)->text to every DOCX text node, preserving the file."""
    try:
        zin = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise FileError_("Not a valid DOCX file.") from exc
    out = io.BytesIO()
    with zin, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            payload = zin.read(item.filename)
            if item.filename == "word/document.xml":
                root = ET.fromstring(payload)
                for node in root.iter(_W + "t"):
                    if node.text:
                        node.text = transform(node.text)
                payload = ET.tostring(root, encoding="utf-8", xml_declaration=True)
            zout.writestr(item, payload)
    return out.getvalue()


def _pdf_text(data: bytes) -> str:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise FileError_("PDF support needs the optional extra: pip install \"sitr[pdf]\".") from exc
    reader = PdfReader(io.BytesIO(data))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


def looks_like_secret_filename(name: str) -> bool:
    return bool(re.search(r"(?i)(password|secret|credential|\.env|id_rsa|\.pem$|\.key$)", name))
