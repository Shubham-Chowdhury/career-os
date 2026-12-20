"""Editable DOCX renderer using python-docx and validated hyperlinks (`MOD-06A`)."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import re
import shutil
import subprocess
import tempfile
from io import BytesIO
from pathlib import Path

from docx import Document
from docx.document import Document as DocxDocument
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Mm, Pt, RGBColor
from docx.text.paragraph import Paragraph

from careeros.cv.eligibility import is_safe_https_url
from careeros.cv.models import CVTemplateConfig, RendererSafeCVDocument
from careeros.cv.render_models import RenderLimits
from careeros.cv.render_pdf import resolve_approved_font_family
from careeros.errors import CVRenderingError

_LO_VERSION_RE = re.compile(r"libreoffice\s+(\d+\.\d+\.\d+)")


def get_python_docx_version() -> str:
    """Return installed python-docx package version."""
    try:
        return importlib_metadata.version("python-docx")
    except importlib_metadata.PackageNotFoundError:
        return "unknown"


def _add_validated_hyperlink(
    paragraph: Paragraph,
    *,
    text: str,
    url: str,
    font_name: str,
    font_size_pt: float,
) -> None:
    """Insert a genuine OOXML clickable hyperlink only for approved safe HTTPS URLs."""
    if not is_safe_https_url(url):
        raise CVRenderingError(
            "Refused to embed unsafe hyperlink URL in DOCX.",
            code="UNSAFE_HYPERLINK",
        )
    part = paragraph.part
    r_id = part.relate_to(url, RT.HYPERLINK, is_external=True)

    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), r_id)

    new_run = OxmlElement("w:r")
    r_pr = OxmlElement("w:rPr")

    r_fonts = OxmlElement("w:rFonts")
    r_fonts.set(qn("w:ascii"), font_name)
    r_fonts.set(qn("w:hAnsi"), font_name)
    r_pr.append(r_fonts)

    sz = OxmlElement("w:sz")
    sz.set(qn("w:val"), str(int(round(font_size_pt * 2))))
    r_pr.append(sz)

    color = OxmlElement("w:color")
    color.set(qn("w:val"), "1A1A1A")
    r_pr.append(color)

    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    r_pr.append(underline)

    new_run.append(r_pr)
    t_elem = OxmlElement("w:t")
    t_elem.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    t_elem.text = text
    new_run.append(t_elem)
    hyperlink.append(new_run)
    paragraph._p.append(hyperlink)


def _configure_document_layout(
    doc: DocxDocument,
    template: CVTemplateConfig,
    font_name: str,
) -> None:
    section = doc.sections[0]
    if template.paper_size == "LETTER":
        section.page_width = Mm(215.9)
        section.page_height = Mm(279.4)
    else:
        section.page_width = Mm(210.0)
        section.page_height = Mm(297.0)

    margin = Mm(float(template.margin_mm))
    section.top_margin = margin
    section.bottom_margin = margin
    section.left_margin = margin
    section.right_margin = margin

    normal = doc.styles["Normal"]
    normal.font.name = font_name
    normal.font.size = Pt(template.font_size_pt)
    normal.font.color.rgb = RGBColor(0x11, 0x11, 0x11)
    normal.paragraph_format.line_spacing = template.line_spacing
    normal.paragraph_format.space_after = Pt(2)


def _scrub_core_properties(doc: DocxDocument, full_name: str) -> None:
    props = doc.core_properties
    props.title = full_name
    props.author = full_name
    props.subject = ""
    props.keywords = ""
    props.comments = ""
    props.category = ""
    props.last_modified_by = "CareerOS"


def render_docx_bytes(
    view: RendererSafeCVDocument,
    template: CVTemplateConfig,
    *,
    limits: RenderLimits | None = None,
    allow_font_fallback: bool = True,
) -> tuple[bytes, str, str, list[str]]:
    """Create genuine editable DOCX bytes from RendererSafeCVDocument.

    Returns (docx_bytes, python_docx_version, font_family_used, warnings).
    """
    eff_limits = limits or RenderLimits()
    font_used, warnings = resolve_approved_font_family(
        template.font_family, allow_fallback=allow_font_fallback
    )

    doc: DocxDocument = Document()
    _configure_document_layout(doc, template, font_used)
    _scrub_core_properties(doc, view.contact.full_name)

    title_p = doc.add_heading(view.contact.full_name, level=0)
    for run in title_p.runs:
        run.font.name = font_used
        run.font.size = Pt(template.font_size_pt + 6.0)
        run.font.color.rgb = RGBColor(0x11, 0x11, 0x11)

    if view.contact.headline:
        hl_p = doc.add_paragraph()
        hl_r = hl_p.add_run(view.contact.headline)
        hl_r.font.name = font_used
        hl_r.font.size = Pt(template.font_size_pt + 0.5)
        hl_r.font.color.rgb = RGBColor(0x33, 0x33, 0x33)

    if view.contact.emails or view.contact.phone or view.contact.links:
        meta_p = doc.add_paragraph()
        wrote_any = False
        for em in view.contact.emails:
            if wrote_any:
                meta_p.add_run("  |  ")
            r = meta_p.add_run(em)
            r.font.name = font_used
            r.font.size = Pt(template.font_size_pt - 1.0)
            wrote_any = True
        if view.contact.phone:
            if wrote_any:
                meta_p.add_run("  |  ")
            r = meta_p.add_run(view.contact.phone)
            r.font.name = font_used
            r.font.size = Pt(template.font_size_pt - 1.0)
            wrote_any = True
        for label, url in view.contact.links.items():
            if wrote_any:
                meta_p.add_run("  |  ")
            _add_validated_hyperlink(
                meta_p,
                text=label,
                url=url,
                font_name=font_used,
                font_size_pt=template.font_size_pt - 1.0,
            )
            wrote_any = True

    for sec in view.sections:
        heading_text = sec.heading.upper() if template.heading_style == "uppercase" else sec.heading
        h_p = doc.add_heading(heading_text, level=1)
        h_p.paragraph_format.space_before = Pt(8)
        h_p.paragraph_format.space_after = Pt(2)
        for run in h_p.runs:
            run.font.name = font_used
            run.font.size = Pt(template.font_size_pt + 1.0)
            run.font.color.rgb = RGBColor(0x11, 0x11, 0x11)

        for ent in sec.entries:
            ent_p = doc.add_paragraph()
            ent_p.paragraph_format.space_before = Pt(3)
            ent_p.paragraph_format.space_after = Pt(1)
            title_r = ent_p.add_run(ent.title)
            title_r.bold = True
            title_r.font.name = font_used
            title_r.font.size = Pt(template.font_size_pt)
            if ent.subtitle:
                sub_r = ent_p.add_run(f" — {ent.subtitle}")
                sub_r.font.name = font_used
                sub_r.font.size = Pt(template.font_size_pt)
            if ent.status_badge:
                badge_r = ent_p.add_run(f"  [{ent.status_badge}]")
                badge_r.font.name = font_used
                badge_r.font.size = Pt(template.font_size_pt - 1.5)
            if ent.date_range:
                date_r = ent_p.add_run(f"  ({ent.date_range})")
                date_r.font.name = font_used
                date_r.font.size = Pt(template.font_size_pt - 0.5)
                date_r.font.color.rgb = RGBColor(0x44, 0x44, 0x44)

            if ent.url:
                url_p = doc.add_paragraph()
                _add_validated_hyperlink(
                    url_p,
                    text=ent.url,
                    url=ent.url,
                    font_name=font_used,
                    font_size_pt=template.font_size_pt - 1.0,
                )
                for extra in ent.extra_urls:
                    url_p.add_run("  |  ")
                    _add_validated_hyperlink(
                        url_p,
                        text=extra,
                        url=extra,
                        font_name=font_used,
                        font_size_pt=template.font_size_pt - 1.0,
                    )

            if ent.description:
                desc_p = doc.add_paragraph()
                desc_r = desc_p.add_run(ent.description)
                desc_r.font.name = font_used
                desc_r.font.size = Pt(template.font_size_pt)

            if ent.tags:
                tags_p = doc.add_paragraph()
                tags_r = tags_p.add_run(", ".join(ent.tags))
                tags_r.font.name = font_used
                tags_r.font.size = Pt(template.font_size_pt - 0.5)
                tags_r.font.color.rgb = RGBColor(0x33, 0x33, 0x33)

            for bul in ent.bullets:
                bul_p = doc.add_paragraph(style="List Bullet")
                bul_p.paragraph_format.space_after = Pt(1)
                bul_r = bul_p.add_run(bul.text)
                bul_r.font.name = font_used
                bul_r.font.size = Pt(template.font_size_pt)

    buf = BytesIO()
    doc.save(buf)
    docx_bytes = buf.getvalue()
    if len(docx_bytes) == 0:
        raise CVRenderingError("Generated DOCX is empty.", code="DOCX_EMPTY_OUTPUT")
    if len(docx_bytes) > eff_limits.max_docx_bytes:
        raise CVRenderingError(
            "Generated DOCX exceeded maximum allowed size.",
            code="DOCX_OUTPUT_LIMIT",
        )
    return docx_bytes, get_python_docx_version(), font_used, warnings


def convert_docx_to_pdf_for_page_check(
    docx_bytes: bytes,
    *,
    timeout_seconds: int = 30,
) -> tuple[bytes | None, str | None, list[str]]:
    """Optionally convert DOCX to PDF via LibreOffice headless for hosted page-count check.

    Returns (pdf_bytes_or_none, libreoffice_version_or_none, warnings).
    """
    soffice = shutil.which("libreoffice") or shutil.which("soffice")
    if soffice is None:
        return None, None, ["docx_pagination_unverified:libreoffice_unavailable"]

    lo_version = "unknown"
    try:
        v_proc = subprocess.run(
            [soffice, "--version"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            check=False,
        )
        m = _LO_VERSION_RE.search(v_proc.stdout.lower())
        if m:
            lo_version = m.group(1)
    except (OSError, subprocess.TimeoutExpired):
        return None, None, ["docx_pagination_unverified:libreoffice_version_failed"]

    with tempfile.TemporaryDirectory(prefix="careeros_lo_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        in_docx = tmp_dir / "candidate.docx"
        out_pdf = tmp_dir / "candidate.pdf"
        in_docx.write_bytes(docx_bytes)
        profile_dir = tmp_dir / "lo_profile"
        profile_dir.mkdir(exist_ok=True)
        try:
            proc = subprocess.run(
                [
                    soffice,
                    f"-env:UserInstallation=file://{profile_dir}",
                    "--headless",
                    "--convert-to",
                    "pdf",
                    "--outdir",
                    str(tmp_dir),
                    str(in_docx),
                ],
                shell=False,
                cwd=str(tmp_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None, lo_version, ["docx_pagination_unverified:libreoffice_timeout_or_error"]
        if proc.returncode != 0 or not out_pdf.is_file() or out_pdf.stat().st_size == 0:
            return None, lo_version, ["docx_pagination_unverified:libreoffice_conversion_failed"]
        return out_pdf.read_bytes(), lo_version, []
