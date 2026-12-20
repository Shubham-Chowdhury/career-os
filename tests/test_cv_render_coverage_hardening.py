"""Targeted behavioral coverage tests for render_docx, render_service, and render_validation."""

from __future__ import annotations

import zipfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from docx import Document
from pypdf import PdfWriter

from careeros.cv.models import (
    ContactHeader,
    CVAudience,
    CVBullet,
    CVEntry,
    CVEntryView,
    CVGenerationRequest,
    CVSection,
    CVSectionKind,
    CVSectionView,
    CVTemplateConfig,
)
from careeros.cv.render_docx import convert_docx_to_pdf_for_page_check, render_docx_bytes
from careeros.cv.render_models import (
    CVDocumentValidationResult,
    RenderFormat,
    RenderLimits,
)
from careeros.cv.render_service import (
    _atomic_write_bytes,
    _select_next_trim_victim,
    render_cv_documents,
)
from careeros.cv.render_validation import (
    validate_docx_artifact,
    validate_pdf_artifact,
    verify_cross_format_parity,
)
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.errors import CVRenderingError


def _blank_pdf_bytes(*, pages: int = 1, width: float = 595.0, height: float = 842.0) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=width, height=height)
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_docx_contact_metadata_and_project_links() -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    assert cv_res.renderer_safe_document is not None
    base_view = cv_res.renderer_safe_document

    rich_contact = ContactHeader(
        full_name="Alex Synthetic",
        headline=None,
        emails=["alex@example.invalid", "alt@example.invalid"],
        phone="+1-555-0100",
        links={
            "GitHub": "https://github.com/example-owner",
            "Portfolio": "https://portfolio.example.com",
        },
    )
    rich_sec = CVSectionView(
        section=CVSectionKind.PROJECTS,
        heading="Projects",
        entries=[
            CVEntryView(
                title="Link Rich Project",
                url="https://github.com/example-owner/repo-a",
                extra_urls=["https://docs.example.com/repo-a"],
                bullets=[],
            )
        ],
    )
    rich_view = base_view.model_copy(update={"contact": rich_contact, "sections": [rich_sec]})
    docx_b, _, _, _ = render_docx_bytes(rich_view, req.template)
    val, extracted = validate_docx_artifact(docx_b, rich_view, req.template)
    assert val.valid is True, val.errors
    assert "alex@example.invalid" in extracted
    assert "alt@example.invalid" in extracted
    assert "+1-555-0100" in extracted
    assert "https://github.com/example-owner" in val.approved_links
    assert "https://portfolio.example.com" in val.approved_links
    assert "https://github.com/example-owner/repo-a" in val.approved_links
    assert "https://docs.example.com/repo-a" in val.approved_links

    # Phone-only metadata (no email, no links)
    phone_only_view = base_view.model_copy(
        update={"contact": ContactHeader(full_name="Alex Synthetic", phone="+1-555-0199")}
    )
    phone_docx, _, _, _ = render_docx_bytes(phone_only_view, req.template)
    val_p, txt_p = validate_docx_artifact(phone_docx, phone_only_view, req.template)
    assert val_p.valid is True, val_p.errors
    assert "+1-555-0199" in txt_p

    # LibreOffice unparseable version string and missing/empty output
    with (
        patch("careeros.cv.render_docx.shutil.which", return_value="/usr/bin/libreoffice"),
        patch(
            "careeros.cv.render_docx.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stdout="weird banner"),
                MagicMock(returncode=0, stdout=""),
            ],
        ),
    ):
        pdf_b, lo_v, lo_w = convert_docx_to_pdf_for_page_check(b"fake")
        assert pdf_b is None and lo_v == "unknown"
        assert "docx_pagination_unverified:libreoffice_conversion_failed" in lo_w

    # Empty DOCX save fails closed
    with (
        patch("careeros.cv.render_docx.Document") as mock_doc_cls,
        pytest.raises(CVRenderingError, match="empty"),
    ):
        mock_doc = MagicMock()
        mock_doc.sections = [MagicMock()]
        mock_doc.styles = {"Normal": MagicMock()}
        mock_doc.save.side_effect = lambda buf: None
        mock_doc_cls.return_value = mock_doc
        render_docx_bytes(base_view, req.template)


def test_render_service_trim_atomic_and_pagination_branches(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    assert cv_res.status == "ready" and cv_res.document is not None
    doc = cv_res.document

    # Multiple optional bullets -> lowest priority / tie-break selected, source immutable
    b_low_a = CVBullet(
        bullet_id="bul_opt_a",
        text="Optional bullet alpha.",
        priority=10,
        source_entity_id="proj_cvpub01",
        evidence_ids=["ev_cvpub01"],
        selection_reason="opt",
    )
    b_low_b = CVBullet(
        bullet_id="bul_opt_b",
        text="Optional bullet beta.",
        priority=10,
        source_entity_id="proj_cvpub01",
        evidence_ids=["ev_cvpub01"],
        selection_reason="opt",
    )
    b_lock = CVBullet(
        bullet_id="bul_lck_01",
        text="Locked bullet text.",
        locked=True,
        priority=1,
        source_entity_id="proj_cvpub01",
        evidence_ids=["ev_cvpub01"],
        selection_reason="lock",
    )
    proj_sec = CVSection(
        section=CVSectionKind.PROJECTS,
        heading="Projects",
        mandatory=True,
        entries=[
            CVEntry(
                entry_id="ent_proj_t1",
                section=CVSectionKind.PROJECTS,
                title="Proj T1",
                bullets=[b_lock, b_low_b, b_low_a],
                mandatory=True,
                source_entity_id="proj_cvpub01",
                selection_reason="test",
            )
        ],
    )
    multi_doc = doc.model_copy(update={"sections": [proj_sec]})
    multi_doc = multi_doc.model_copy(
        update={"semantic_digest": multi_doc.compute_semantic_digest()}
    )
    victim = _select_next_trim_victim(multi_doc, [CVSectionKind.PROJECTS])
    assert victim is not None
    trimmed_doc, decision = victim
    assert decision.item_id == "bul_opt_a"
    assert decision.item_kind == "bullet"
    assert trimmed_doc.semantic_digest == trimmed_doc.compute_semantic_digest()
    assert len(multi_doc.sections[0].entries[0].bullets) == 3

    # Only locked/mandatory content -> no eligible victim
    only_mand_sec = CVSection(
        section=CVSectionKind.PROJECTS,
        heading="Projects",
        mandatory=True,
        entries=[
            CVEntry(
                entry_id="ent_proj_m1",
                section=CVSectionKind.PROJECTS,
                title="Proj M1",
                bullets=[b_lock],
                mandatory=True,
                source_entity_id="proj_cvpub01",
                selection_reason="test",
            )
        ],
    )
    mand_doc = doc.model_copy(update={"sections": [only_mand_sec]})
    assert _select_next_trim_victim(mand_doc, [CVSectionKind.PROJECTS]) is None

    # Atomic write failure preserves existing artifact and removes temp file
    target = tmp_path / "existing.pdf"
    target.write_bytes(b"original-valid")
    with (
        patch("careeros.cv.render_service.os.replace", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        _atomic_write_bytes(target, b"partial-bad")
    assert target.read_bytes() == b"original-valid"
    leftovers = list(tmp_path.glob(".careeros_tmp_*"))
    assert leftovers == []

    # Invalid PDF validation blocks without publishing
    bad_pdf_val = CVDocumentValidationResult(
        valid=False, format=RenderFormat.PDF, page_count=1, errors=["pdf_no_extractable_text"]
    )
    out_inv = tmp_path / "inv_pdf"
    with (
        patch(
            "careeros.cv.render_service.render_pdf_bytes",
            return_value=(b"%PDF-1.4 ok", "0.14.2", "Liberation Sans", []),
        ),
        patch(
            "careeros.cv.render_service.validate_pdf_artifact",
            return_value=(bad_pdf_val, ""),
        ),
    ):
        res_inv = render_cv_documents(
            snap, req, cv_res, output_dir=out_inv, formats=(RenderFormat.PDF,)
        )
    assert res_inv.status == "blocked"
    assert "pdf_no_extractable_text" in res_inv.blockers
    assert not (out_inv / "cv_public.pdf").exists()

    # Cross-format parity failure blocks without publishing
    ok_pdf_val = CVDocumentValidationResult(
        valid=True, format=RenderFormat.PDF, page_count=1, extracted_text_chars=100
    )
    ok_docx_val = CVDocumentValidationResult(
        valid=True, format=RenderFormat.DOCX, page_count=1, extracted_text_chars=100
    )
    out_par = tmp_path / "bad_par"
    with (
        patch(
            "careeros.cv.render_service.render_pdf_bytes",
            return_value=(b"%PDF-1.4 ok", "0.14.2", "Liberation Sans", []),
        ),
        patch(
            "careeros.cv.render_service.validate_pdf_artifact",
            return_value=(ok_pdf_val, "pdf text"),
        ),
        patch(
            "careeros.cv.render_service.render_docx_bytes",
            return_value=(b"docx-ok", "1.2.0", "Liberation Sans", []),
        ),
        patch(
            "careeros.cv.render_service.validate_docx_artifact",
            return_value=(ok_docx_val, "docx text"),
        ),
        patch(
            "careeros.cv.render_service.convert_docx_to_pdf_for_page_check",
            return_value=(None, None, ["docx_pagination_unverified:libreoffice_unavailable"]),
        ),
        patch(
            "careeros.cv.render_service.verify_cross_format_parity",
            return_value=(False, ["parity_mismatch:bullet"]),
        ),
    ):
        res_par = render_cv_documents(
            snap,
            req,
            cv_res,
            output_dir=out_par,
            formats=(RenderFormat.PDF, RenderFormat.DOCX),
            verify_docx_pagination=True,
        )
    assert res_par.status == "blocked"
    assert "parity_mismatch:bullet" in res_par.blockers
    assert not out_par.exists()

    # DOCX-only with pagination disabled + no-progress detection
    with (
        patch(
            "careeros.cv.render_service.render_pdf_bytes",
            return_value=(b"%PDF-1.4 ok", "0.14.2", "Liberation Sans", []),
        ),
        patch(
            "careeros.cv.render_service.validate_pdf_artifact",
            return_value=(
                CVDocumentValidationResult(valid=False, format=RenderFormat.PDF, page_count=2),
                "text",
            ),
        ),
        patch(
            "careeros.cv.render_service._select_next_trim_victim",
            return_value=None,
        ),
    ):
        res_np = render_cv_documents(
            snap, req, cv_res, output_dir=tmp_path / "np", formats=(RenderFormat.PDF,)
        )
    assert res_np.status == "blocked"
    assert res_np.blockers == ["mandatory_content_exceeds_page_limit"]

    # DOCX-only with verification disabled
    res_donly = render_cv_documents(
        snap,
        req,
        cv_res,
        output_dir=tmp_path / "donly",
        formats=(RenderFormat.DOCX,),
        verify_docx_pagination=False,
    )
    assert res_donly.status == "rendered", res_donly.blockers
    assert len(res_donly.artifacts) == 1
    assert res_donly.artifacts[0].format == RenderFormat.DOCX
    assert res_donly.artifacts[0].page_count_verified is False


def test_validation_pdf_docx_and_early_rejection_security() -> None:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    assert cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document
    tmpl = CVTemplateConfig(max_pages=1)

    # Blank 2-page PDF with wrong paper size -> detects page limit, paper size, missing content
    bad_pdf = _blank_pdf_bytes(pages=2, width=400.0, height=400.0)
    val_pdf, _ = validate_pdf_artifact(bad_pdf, view, tmpl)
    assert not val_pdf.valid
    assert "pdf_page_limit_exceeded:2>1" in val_pdf.errors
    assert "pdf_paper_size_mismatch:page_1" in val_pdf.errors
    assert "pdf_no_extractable_text" in val_pdf.errors
    assert "pdf_missing_contact_name" in val_pdf.errors

    # DOCX early rejection: oversized bytes rejected before zipfile.ZipFile
    with patch("careeros.cv.render_validation.zipfile.ZipFile") as mock_zf:
        val_big_d, _ = validate_docx_artifact(
            b"x" * 20_000, view, tmpl, limits=RenderLimits(max_docx_bytes=16_384)
        )
    assert not val_big_d.valid and val_big_d.errors == ["docx_exceeds_size_limit"]
    mock_zf.assert_not_called()

    # DOCX early rejection: uncompressed size limit rejects before member decompression
    buf_bomb = BytesIO()
    with zipfile.ZipFile(buf_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", "A" * 100_000)
    with patch("careeros.cv.render_validation.Document") as mock_doc:
        val_uncomp, _ = validate_docx_artifact(
            buf_bomb.getvalue(),
            view,
            tmpl,
            limits=RenderLimits(max_docx_uncompressed_bytes=65_536),
        )
    assert not val_uncomp.valid and val_uncomp.errors == ["docx_uncompressed_size_limit_exceeded"]
    mock_doc.assert_not_called()

    # DOCX corrupt UTF-8 XML and invalid .rels XML
    buf_xml = BytesIO()
    with zipfile.ZipFile(buf_xml, "w") as zf:
        zf.writestr("word/document.xml", b"\xff\xfe\xfd")
        zf.writestr("word/_rels/document.xml.rels", "<not-valid-xml")
    val_xml, _ = validate_docx_artifact(buf_xml.getvalue(), view, tmpl)
    assert not val_xml.valid
    assert "docx_corrupt_xml_entry" in val_xml.errors
    assert "docx_invalid_rels_xml" in val_xml.errors

    # Valid DOCX container missing editable text + canary in core properties + page overflow
    empty_doc = Document()
    empty_doc.core_properties.comments = "ev_meta_leak99"
    empty_buf = BytesIO()
    empty_doc.save(empty_buf)
    val_sem, _ = validate_docx_artifact(
        empty_buf.getvalue(), view, tmpl, rendered_page_count=2
    )
    assert not val_sem.valid
    assert "docx_no_editable_text" in val_sem.errors
    assert "docx_missing_contact_name" in val_sem.errors
    assert "docx_metadata_leak" in val_sem.errors
    assert "docx_page_limit_exceeded:2>1" in val_sem.errors

    # Parity check passes when normalized content matches both sides
    full_tokens = [view.contact.full_name]
    for sec in view.sections:
        full_tokens.append(sec.heading)
        for ent in sec.entries:
            full_tokens.append(ent.title)
            full_tokens.extend(b.text for b in ent.bullets)
    joined = "\n".join(full_tokens)
    ok_par, errs_par = verify_cross_format_parity(view, pdf_text=joined, docx_text=joined)
    assert ok_par is True and errs_par == []
