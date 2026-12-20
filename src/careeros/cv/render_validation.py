"""Independent PDF/DOCX reopening validation and cross-format parity checks (`MOD-06A`)."""

from __future__ import annotations

import re
import unicodedata
import zipfile
from io import BytesIO
from xml.etree import ElementTree as ET

from docx import Document
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from careeros.cv.eligibility import is_safe_https_url
from careeros.cv.models import CVTemplateConfig, RendererSafeCVDocument
from careeros.cv.render_models import (
    CVDocumentValidationResult,
    RenderFormat,
    RenderLimits,
)

_A4_MM: tuple[float, float] = (210.0, 297.0)
_LETTER_MM: tuple[float, float] = (215.9, 279.4)
_PT_TO_MM: float = 25.4 / 72.0
_PAPER_TOLERANCE_MM: float = 3.0

_FORBIDDEN_PDF_TOKENS: tuple[str, ...] = (
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/Launch",
    "/EmbeddedFiles",
)
_LEAK_RE = re.compile(
    r"(AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}"
    r"|sk-[0-9A-Za-z]{20,}|certificates/raw/|C:\\\\|/home/runner/|/tmp/"
    r"|\bev_[a-zA-Z0-9_-]{3,}\b|\bappr_[a-zA-Z0-9_-]{3,}\b)"
)


def normalize_for_parity(text: str) -> str:
    """Deterministic NFC Unicode and whitespace normalization for parity checks."""
    nfc = unicodedata.normalize("NFC", text)
    return re.sub(r"\s+", " ", nfc).strip().casefold()


def _expected_paper_mm(template: CVTemplateConfig) -> tuple[float, float]:
    return _LETTER_MM if template.paper_size == "LETTER" else _A4_MM


def _collect_expected_links(view: RendererSafeCVDocument) -> set[str]:
    links = set(view.contact.links.values())
    for sec in view.sections:
        for ent in sec.entries:
            if ent.url:
                links.add(ent.url)
            links.update(ent.extra_urls)
    return links


def validate_pdf_artifact(
    pdf_bytes: bytes,
    view: RendererSafeCVDocument,
    template: CVTemplateConfig,
    *,
    limits: RenderLimits | None = None,
) -> tuple[CVDocumentValidationResult, str]:
    """Independently reopen and validate a PDF artifact using pypdf."""
    eff_limits = limits or RenderLimits()
    errors: list[str] = []
    warnings: list[str] = []
    approved_links: list[str] = []

    if not pdf_bytes or not pdf_bytes.startswith(b"%PDF-"):
        return (
            CVDocumentValidationResult(
                valid=False,
                format=RenderFormat.PDF,
                errors=["invalid_pdf_header"],
            ),
            "",
        )
    if len(pdf_bytes) > eff_limits.max_pdf_bytes:
        return (
            CVDocumentValidationResult(
                valid=False,
                format=RenderFormat.PDF,
                errors=["pdf_exceeds_size_limit"],
            ),
            "",
        )

    try:
        reader = PdfReader(BytesIO(pdf_bytes))
    except (PdfReadError, ValueError, OSError):
        return (
            CVDocumentValidationResult(
                valid=False,
                format=RenderFormat.PDF,
                errors=["pdf_parse_failed"],
            ),
            "",
        )

    page_count = len(reader.pages)
    if page_count < 1:
        errors.append("pdf_has_no_pages")
    if page_count > template.max_pages:
        errors.append(f"pdf_page_limit_exceeded:{page_count}>{template.max_pages}")

    exp_w, exp_h = _expected_paper_mm(template)
    paper_ok = True
    extracted_parts: list[str] = []
    found_urls: list[str] = []

    for idx, page in enumerate(reader.pages, start=1):
        w_mm = float(page.mediabox.width) * _PT_TO_MM
        h_mm = float(page.mediabox.height) * _PT_TO_MM
        if abs(w_mm - exp_w) > _PAPER_TOLERANCE_MM or abs(h_mm - exp_h) > _PAPER_TOLERANCE_MM:
            paper_ok = False
            errors.append(f"pdf_paper_size_mismatch:page_{idx}")

        page_text = page.extract_text() or ""
        extracted_parts.append(page_text)

        annots = page.get("/Annots")
        if annots is not None:
            for annot_ref in annots:
                annot = annot_ref.get_object()
                action = annot.get("/A")
                if action is not None and "/URI" in action:
                    uri = str(action["/URI"])
                    found_urls.append(uri)

    full_text = "\n".join(extracted_parts)
    if not full_text.strip():
        errors.append("pdf_no_extractable_text")

    norm_text = normalize_for_parity(full_text)
    if normalize_for_parity(view.contact.full_name) not in norm_text:
        errors.append("pdf_missing_contact_name")

    for sec in view.sections:
        expected_h = sec.heading.upper() if template.heading_style == "uppercase" else sec.heading
        if normalize_for_parity(expected_h) not in norm_text:
            errors.append(f"pdf_missing_section:{sec.section.value}")
        for ent in sec.entries:
            if normalize_for_parity(ent.title) not in norm_text:
                errors.append(f"pdf_missing_entry:{ent.title[:32]}")
            for bul in ent.bullets:
                if normalize_for_parity(bul.text) not in norm_text:
                    errors.append("pdf_missing_bullet_text")

    expected_links = _collect_expected_links(view)
    for url in found_urls:
        if not is_safe_https_url(url):
            errors.append("pdf_unsafe_hyperlink")
        elif url not in expected_links:
            errors.append("pdf_unexpected_hyperlink")
        else:
            approved_links.append(url)

    # Check raw structural tokens for dangerous PDF actions / attachments
    raw_latin = pdf_bytes.decode("latin-1", errors="ignore")
    for tok in _FORBIDDEN_PDF_TOKENS:
        if tok in raw_latin:
            errors.append(f"pdf_forbidden_token:{tok.lstrip('/')}")

    if _LEAK_RE.search(full_text):
        errors.append("pdf_secret_or_internal_id_leak")

    meta = reader.metadata
    if meta is not None:
        meta_blob = " ".join(str(v) for v in meta.values() if v is not None)
        if _LEAK_RE.search(meta_blob):
            errors.append("pdf_metadata_leak")

    return (
        CVDocumentValidationResult(
            valid=not errors,
            format=RenderFormat.PDF,
            page_count=page_count if page_count >= 1 else None,
            paper_size_ok=paper_ok,
            extracted_text_chars=len(full_text.strip()),
            approved_links=sorted(set(approved_links)),
            errors=sorted(set(errors)),
            warnings=warnings,
        ),
        full_text,
    )


def validate_docx_artifact(
    docx_bytes: bytes,
    view: RendererSafeCVDocument,
    template: CVTemplateConfig,
    *,
    limits: RenderLimits | None = None,
    rendered_page_count: int | None = None,
) -> tuple[CVDocumentValidationResult, str]:
    """Independently inspect DOCX ZIP/XML package and text contents with bounded limits."""
    eff_limits = limits or RenderLimits()
    errors: list[str] = []
    warnings: list[str] = []
    approved_links: list[str] = []

    if not docx_bytes:
        return (
            CVDocumentValidationResult(
                valid=False,
                format=RenderFormat.DOCX,
                errors=["docx_empty_bytes"],
            ),
            "",
        )
    if len(docx_bytes) > eff_limits.max_docx_bytes:
        return (
            CVDocumentValidationResult(
                valid=False,
                format=RenderFormat.DOCX,
                errors=["docx_exceeds_size_limit"],
            ),
            "",
        )

    try:
        zf = zipfile.ZipFile(BytesIO(docx_bytes), "r")
    except (zipfile.BadZipFile, OSError):
        return (
            CVDocumentValidationResult(
                valid=False,
                format=RenderFormat.DOCX,
                errors=["docx_invalid_zip"],
            ),
            "",
        )

    expected_links = _collect_expected_links(view)
    with zf:
        infos = zf.infolist()
        if len(infos) > eff_limits.max_docx_zip_entries:
            return (
                CVDocumentValidationResult(
                    valid=False,
                    format=RenderFormat.DOCX,
                    errors=["docx_zip_entry_limit_exceeded"],
                ),
                "",
            )
        total_uncompressed = sum(i.file_size for i in infos)
        if total_uncompressed > eff_limits.max_docx_uncompressed_bytes:
            return (
                CVDocumentValidationResult(
                    valid=False,
                    format=RenderFormat.DOCX,
                    errors=["docx_uncompressed_size_limit_exceeded"],
                ),
                "",
            )

        names = {i.filename for i in infos}
        if "word/document.xml" not in names:
            return (
                CVDocumentValidationResult(
                    valid=False,
                    format=RenderFormat.DOCX,
                    errors=["docx_missing_document_xml"],
                ),
                "",
            )
        for name in names:
            low = name.lower()
            if "vbaproject" in low or low.endswith(".bin") or low.endswith(".exe"):
                errors.append("docx_macro_or_binary_embedded")
            if low.endswith(".xml") or low.endswith(".rels"):
                try:
                    raw_xml = zf.read(name).decode("utf-8", errors="strict")
                except (UnicodeDecodeError, KeyError, zipfile.BadZipFile):
                    errors.append("docx_corrupt_xml_entry")
                    continue
                if _LEAK_RE.search(raw_xml):
                    errors.append("docx_xml_secret_or_internal_id_leak")
                if low.endswith(".rels"):
                    try:
                        root = ET.fromstring(raw_xml)
                    except ET.ParseError:
                        errors.append("docx_invalid_rels_xml")
                        continue
                    for rel in root:
                        mode = rel.attrib.get("TargetMode", "")
                        target = rel.attrib.get("Target", "")
                        if mode == "External":
                            if not is_safe_https_url(target):
                                errors.append("docx_unsafe_external_relationship")
                            elif target not in expected_links:
                                errors.append("docx_unexpected_external_relationship")
                            else:
                                approved_links.append(target)

    try:
        doc = Document(BytesIO(docx_bytes))
    except Exception:
        return (
            CVDocumentValidationResult(
                valid=False,
                format=RenderFormat.DOCX,
                errors=sorted(set([*errors, "docx_parse_failed"])),
            ),
            "",
        )

    paragraphs = [p.text for p in doc.paragraphs if p.text.strip()]
    full_text = "\n".join(paragraphs)
    if not full_text.strip():
        errors.append("docx_no_editable_text")

    norm_text = normalize_for_parity(full_text)
    if normalize_for_parity(view.contact.full_name) not in norm_text:
        errors.append("docx_missing_contact_name")

    heading_texts = {
        normalize_for_parity(p.text)
        for p in doc.paragraphs
        if p.style is not None and p.style.name in ("Heading 1", "Title")
    }
    for sec in view.sections:
        expected_h = sec.heading.upper() if template.heading_style == "uppercase" else sec.heading
        if normalize_for_parity(expected_h) not in heading_texts:
            errors.append(f"docx_missing_heading_style:{sec.section.value}")
        for ent in sec.entries:
            if normalize_for_parity(ent.title) not in norm_text:
                errors.append(f"docx_missing_entry:{ent.title[:32]}")
            for bul in ent.bullets:
                if normalize_for_parity(bul.text) not in norm_text:
                    errors.append("docx_missing_bullet_text")

    props_blob = " ".join(
        str(v)
        for v in (
            doc.core_properties.title,
            doc.core_properties.author,
            doc.core_properties.subject,
            doc.core_properties.keywords,
            doc.core_properties.comments,
        )
        if v
    )
    if _LEAK_RE.search(props_blob):
        errors.append("docx_metadata_leak")

    if rendered_page_count is not None and rendered_page_count > template.max_pages:
        errors.append(f"docx_page_limit_exceeded:{rendered_page_count}>{template.max_pages}")

    return (
        CVDocumentValidationResult(
            valid=not errors,
            format=RenderFormat.DOCX,
            page_count=rendered_page_count,
            paper_size_ok=True,
            extracted_text_chars=len(full_text.strip()),
            approved_links=sorted(set(approved_links)),
            errors=sorted(set(errors)),
            warnings=warnings,
        ),
        full_text,
    )


def verify_cross_format_parity(
    view: RendererSafeCVDocument,
    *,
    pdf_text: str,
    docx_text: str,
) -> tuple[bool, list[str]]:
    """Verify PDF and DOCX extracted text contain equivalent renderer-safe content."""
    norm_pdf = normalize_for_parity(pdf_text)
    norm_docx = normalize_for_parity(docx_text)
    mismatches: list[str] = []

    required_tokens: list[tuple[str, str]] = [("contact_name", view.contact.full_name)]
    for sec in view.sections:
        required_tokens.append((f"section:{sec.section.value}", sec.heading))
        for ent in sec.entries:
            required_tokens.append((f"entry:{ent.title[:24]}", ent.title))
            for bul in ent.bullets:
                required_tokens.append(("bullet", bul.text))

    for label, raw in required_tokens:
        needle = normalize_for_parity(raw)
        if not needle:
            continue
        in_pdf = needle in norm_pdf
        in_docx = needle in norm_docx
        if not (in_pdf and in_docx):
            mismatches.append(f"parity_mismatch:{label}")

    return not mismatches, sorted(set(mismatches))
