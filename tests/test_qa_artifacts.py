"""Groups A, B, D, E tests: artifact presence, DOCX pagination, provenance & equivalence."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVGenerationRequest,
    CVTemplateConfig,
)
from careeros.cv.render_docx import render_docx_bytes
from careeros.cv.render_models import (
    CVRenderResult,
    RenderArtifactReport,
    RenderFormat,
)
from careeros.cv.render_pdf import render_pdf_bytes
from careeros.cv.render_service import render_cv_documents
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.enums import PublicationDestination
from careeros.qa.artifacts import _find_unexpected_visible_tokens, run_artifact_integrity_gate
from careeros.qa.grounding import run_final_cv_gate
from careeros.qa.models import QACandidateIntent, QAGateStatus

_TS = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)


def test_group_a_artifact_presence_and_portfolio_only() -> None:
    # A10. Semantic preview without physical artifacts -> NOT_RUN
    prev_res, _, _ = run_artifact_integrity_gate(
        view=None,
        template=None,
        render_result=None,
        intent=QACandidateIntent.SEMANTIC_PREVIEW,
    )
    assert prev_res.status == QAGateStatus.NOT_RUN

    # A9. Portfolio-only with no CV artifacts -> PASS (not applicable)
    po_res, surfs, digs = run_artifact_integrity_gate(
        view=None,
        template=None,
        render_result=None,
        intent=QACandidateIntent.PORTFOLIO_ONLY,
    )
    assert po_res.status == QAGateStatus.PASS
    assert surfs == {}
    assert digs == {}

    # Portfolio-only with unexpected CV bytes -> FAIL
    po_bad, _, _ = run_artifact_integrity_gate(
        view=None,
        template=None,
        render_result=None,
        pdf_bytes=b"%PDF-1.4",
        intent=QACandidateIntent.PORTFOLIO_ONLY,
    )
    assert po_bad.status == QAGateStatus.FAIL
    assert "artifact_unexpected_for_portfolio_only" in po_bad.finding_codes

    # A1. CV_RELEASE missing context -> FAIL
    miss_res, _, _ = run_artifact_integrity_gate(
        view=None,
        template=None,
        render_result=None,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert miss_res.status == QAGateStatus.FAIL
    assert "artifact_missing_verification_context" in miss_res.finding_codes


def test_group_b_e_real_rendered_pdf_docx_pagination_and_equivalence(tmp_path: Path) -> None:
    snap = build_synthetic_cv_snapshot()
    tmpl = CVTemplateConfig()
    req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        template=tmpl,
        contact_policy=ContactDisclosurePolicy(include_public_emails=["public@example.dev"]),
        generated_at=_TS,
    )
    cv_res = generate_cv_candidate(snap, req, owner_contact_policy=req.contact_policy)
    assert cv_res.status == "ready" and cv_res.renderer_safe_document is not None
    assert cv_res.document is not None
    view = cv_res.renderer_safe_document

    # D1. Genuine render_cv_documents -> QA final_cv_gate passes with separate digests
    render_real = render_cv_documents(
        snap,
        req,
        cv_res,
        output_dir=tmp_path,
        owner_contact_policy=req.contact_policy,
        rendered_at=_TS,
    )
    assert render_real.status == "rendered"
    assert render_real.template_config_digest == tmpl.template_digest()
    assert render_real.final_document is not None
    assert (
        run_final_cv_gate(
            snap,
            cv_document=render_real.final_document,
            cv_view=view,
            template=tmpl,
            render_result=render_real,
        ).status
        == QAGateStatus.PASS
    )

    # B1 / E1. Genuine hosted LibreOffice DOCX pagination + PDF/DOCX equivalence
    pdf_bytes = (tmp_path / "cv_public.pdf").read_bytes()
    docx_bytes = (tmp_path / "cv_public.docx").read_bytes()
    ok_res, surfs, digs = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=render_real,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert ok_res.status == QAGateStatus.PASS, ok_res.finding_codes
    assert ok_res.details.get("docx_page_count_method") == "libreoffice_pdf"
    assert "cv.pdf.text" in surfs and "cv.docx.text" in surfs
    assert digs["pdf"] == f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"
    assert digs["docx"] == f"sha256:{hashlib.sha256(docx_bytes).hexdigest()}"

    # E4 / E6. Unexpected fabricated visible text detected
    assert "fabricated999" in _find_unexpected_visible_tokens(
        "Alex Mercer fabricated999 achievement", view, tmpl
    )

    # A2 / A3 / A5 / A7. Missing PDF/DOCX, duplicate format report, report without bytes
    pdf_rep = next(a for a in render_real.artifacts if a.format == RenderFormat.PDF)
    docx_rep = next(a for a in render_real.artifacts if a.format == RenderFormat.DOCX)
    dup_rr = render_real.model_copy(update={"artifacts": [pdf_rep, pdf_rep, docx_rep]})
    dup_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=dup_rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=None,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert "artifact_duplicate_format_report" in dup_res.finding_codes
    assert "docx_artifact_missing" in dup_res.finding_codes
    assert "docx_report_without_bytes" in dup_res.finding_codes

    # B3. Declared vs actual DOCX page count mismatch fails closed
    bad_pg_docx = docx_rep.model_copy(update={"page_count": 2})
    bad_pg_rr = render_real.model_copy(update={"artifacts": [pdf_rep, bad_pg_docx]})
    pg_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=bad_pg_rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        intent=QACandidateIntent.CV_RELEASE,
        require_verified_docx_page_count=False,  # Ignored in CV_RELEASE!
    )
    assert pg_res.status == QAGateStatus.FAIL
    assert "docx_page_count_mismatch" in pg_res.finding_codes

    # E2 / E3 / A4 / A8. Corrupt and empty artifacts fail closed
    empty_rr = render_real.model_copy(update={"status": "blocked", "artifacts": []})
    e_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=empty_rr,
        pdf_bytes=b"",
        docx_bytes=b"",
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert e_res.status == QAGateStatus.FAIL
    assert "artifact_render_not_succeeded" in e_res.finding_codes
    assert "pdf_empty_artifact" in e_res.finding_codes
    assert "docx_empty_artifact" in e_res.finding_codes
    assert RenderFormat.PDF.value == "pdf"


def test_group_b_converter_unavailable_and_tampered_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    snap = build_synthetic_cv_snapshot()
    tmpl = CVTemplateConfig()
    req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        template=tmpl,
        contact_policy=ContactDisclosurePolicy(include_public_emails=["public@example.dev"]),
        generated_at=_TS,
    )
    cv_res = generate_cv_candidate(snap, req, owner_contact_policy=req.contact_policy)
    assert cv_res.status == "ready" and cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document

    pdf_bytes, pdf_ver, pdf_font, _ = render_pdf_bytes(view, tmpl)
    docx_bytes, docx_ver, docx_font, _ = render_docx_bytes(view, tmpl)
    pdf_rep = RenderArtifactReport(
        format=RenderFormat.PDF,
        filename="cv_public.pdf",
        sha256=f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}",
        byte_size=len(pdf_bytes),
        page_count=1,
        page_count_method="pypdf",
        page_count_verified=True,
        tool_name="typst",
        tool_version=pdf_ver,
        font_family_used=pdf_font,
    )
    docx_rep = RenderArtifactReport(
        format=RenderFormat.DOCX,
        filename="cv_public.docx",
        sha256=f"sha256:{hashlib.sha256(docx_bytes).hexdigest()}",
        byte_size=len(docx_bytes),
        page_count=1,
        page_count_method="libreoffice_pdf",
        page_count_verified=True,
        tool_name="python-docx",
        tool_version=docx_ver,
        font_family_used=docx_font,
    )
    rr = CVRenderResult(
        status="rendered",
        audience=CVAudience.PUBLIC,
        destination=PublicationDestination.PUBLIC_CV,
        template_id=tmpl.template_id,
        template_version=tmpl.template_version,
        template_digest=tmpl.template_digest(),
        artifacts=[pdf_rep, docx_rep],
        parity_ok=True,
        rendered_at=_TS,
    )

    import careeros.qa.artifacts as qa_art

    monkeypatch.setattr(
        qa_art,
        "convert_docx_to_pdf_for_page_check",
        lambda *_a, **_kw: (None, None, ["libreoffice_unavailable"]),
    )
    unav_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert unav_res.status == QAGateStatus.FAIL
    assert "docx_physical_pagination_unavailable" in unav_res.finding_codes

    # Invalid converted PDF fails closed
    monkeypatch.setattr(
        qa_art,
        "convert_docx_to_pdf_for_page_check",
        lambda *_a, **_kw: (b"not a pdf", "7.6", []),
    )
    inv_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert inv_res.status == QAGateStatus.FAIL
    assert "docx_converted_pdf_invalid" in inv_res.finding_codes


def test_fix007_fix008_modified_docx_unicode_ordering_and_coverage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from io import BytesIO

    from docx import Document

    import careeros.qa.artifacts as qa_art

    snap = build_synthetic_cv_snapshot()
    tmpl = CVTemplateConfig()
    req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        template=tmpl,
        contact_policy=ContactDisclosurePolicy(include_public_emails=["public@example.dev"]),
        generated_at=_TS,
    )
    cv_res = generate_cv_candidate(snap, req, owner_contact_policy=req.contact_policy)
    assert cv_res.status == "ready" and cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document

    # Unicode & single-character unexpected tokens are NOT ignored (FIX-006 / FIX-007E)
    assert "é" in _find_unexpected_visible_tokens("Alex Mercer é", view, tmpl)
    assert "z" in _find_unexpected_visible_tokens("Alex Mercer z", view, tmpl)

    # Test A: genuine DOCX modified with extra fabricated statement + recomputed hash/size
    pdf_bytes, pdf_ver, pdf_font, _ = render_pdf_bytes(view, tmpl)
    docx_bytes, docx_ver, docx_font, _ = render_docx_bytes(view, tmpl)
    mod_doc = Document(BytesIO(docx_bytes))
    mod_doc.add_paragraph("Fabricated 99x revenue growth")
    buf = BytesIO()
    mod_doc.save(buf)
    tampered_docx = buf.getvalue()

    pdf_rep = RenderArtifactReport(
        format=RenderFormat.PDF,
        filename="cv_public.pdf",
        sha256=f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}",
        byte_size=len(pdf_bytes),
        page_count=2,  # Deliberate PDF declared vs actual mismatch
        page_count_method="pypdf",
        page_count_verified=True,
        tool_name="typst",
        tool_version=pdf_ver,
        font_family_used=pdf_font,
    )
    docx_rep = RenderArtifactReport(
        format=RenderFormat.DOCX,
        filename="cv_public.docx",
        sha256=f"sha256:{hashlib.sha256(tampered_docx).hexdigest()}",
        byte_size=len(tampered_docx),
        page_count=1,
        page_count_method="libreoffice_pdf",
        page_count_verified=True,
        tool_name="python-docx",
        tool_version=docx_ver,
        font_family_used=docx_font,
    )
    rr = CVRenderResult(
        status="rendered",
        audience=CVAudience.PUBLIC,
        destination=PublicationDestination.PUBLIC_CV,
        template_id=tmpl.template_id,
        template_version=tmpl.template_version,
        template_digest=tmpl.template_digest(),
        artifacts=[pdf_rep, docx_rep],
        parity_ok=True,
        rendered_at=_TS,
    )

    monkeypatch.setattr(
        qa_art,
        "convert_docx_to_pdf_for_page_check",
        lambda *_a, **_kw: (pdf_bytes, "7.6", []),
    )
    res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=tampered_docx,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert res.status == QAGateStatus.FAIL
    assert "pdf_page_count_mismatch" in res.finding_codes
    assert "docx_unexpected_visible_content" in res.finding_codes

    # Structural validation failure prevents LibreOffice invocation (FIX-005)
    called = False

    def _should_not_call(*_a: object, **_kw: object) -> tuple[bytes | None, str | None, list[str]]:
        nonlocal called
        called = True
        return None, None, []

    monkeypatch.setattr(qa_art, "convert_docx_to_pdf_for_page_check", _should_not_call)
    bad_docx_rep = docx_rep.model_copy(
        update={
            "sha256": f"sha256:{hashlib.sha256(b'corrupt').hexdigest()}",
            "byte_size": len(b"corrupt"),
        }
    )
    bad_rr = rr.model_copy(update={"artifacts": [pdf_rep, bad_docx_rep]})
    run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=bad_rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=b"corrupt",
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert called is False

    # Unexpected DOCX table rejected (FIX-006)
    called = False
    tbl_doc = Document(BytesIO(docx_bytes))
    tbl_doc.add_table(rows=1, cols=1)
    tbuf = BytesIO()
    tbl_doc.save(tbuf)
    tbl_docx = tbuf.getvalue()
    tbl_rep = docx_rep.model_copy(
        update={
            "sha256": f"sha256:{hashlib.sha256(tbl_docx).hexdigest()}",
            "byte_size": len(tbl_docx),
        }
    )
    tbl_rr = rr.model_copy(update={"artifacts": [pdf_rep, tbl_rep]})
    tbl_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=tbl_rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=tbl_docx,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert "docx_unexpected_table" in tbl_res.finding_codes
    assert called is False  # LibreOffice MUST NOT run when table is present (FIX-003)


def test_fix002_fix004_fix006_page_counts_tokens_and_real_pdf_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from io import BytesIO

    from pypdf import PdfWriter

    import careeros.qa.artifacts as qa_art

    snap = build_synthetic_cv_snapshot()
    tmpl = CVTemplateConfig()
    req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        template=tmpl,
        contact_policy=ContactDisclosurePolicy(
            include_headline=True,
            include_public_emails=["public@example.dev"],
            allowed_link_keys=["github"],
        ),
        generated_at=_TS,
    )
    cv_res = generate_cv_candidate(snap, req, owner_contact_policy=req.contact_policy)
    assert cv_res.status == "ready" and cv_res.renderer_safe_document is not None
    view = cv_res.renderer_safe_document
    view_with_phone = view.model_copy(
        update={"contact": view.contact.model_copy(update={"phone": "+1-555-0100"})}
    )

    # Single-token missing segment is detected (no longer skipped!)
    assert _find_unexpected_visible_tokens("Alex Mercer", view_with_phone, tmpl) != []

    # Real Typst PDF mutated by adding a fabricated claim via modified view + recomputed hash
    mod_view = view.model_copy(
        update={"contact": view.contact.model_copy(update={"headline": "Fabricated 10x Architect"})}
    )
    extra_pdf, pdf_ver, pdf_font, _ = render_pdf_bytes(mod_view, tmpl)
    pdf_bytes, _, _, _ = render_pdf_bytes(view, tmpl)
    docx_bytes, docx_ver, docx_font, _ = render_docx_bytes(view, tmpl)

    # Build a real 0-page PDF and a real 2-page PDF via pypdf
    w0 = PdfWriter()
    b0 = BytesIO()
    w0.write(b0)
    zero_pdf = b0.getvalue()

    w2 = PdfWriter()
    w2.add_blank_page(width=595, height=842)
    w2.add_blank_page(width=595, height=842)
    b2 = BytesIO()
    w2.write(b2)
    two_page_pdf = b2.getvalue()

    pdf_rep_extra = RenderArtifactReport(
        format=RenderFormat.PDF,
        filename="cv_public.pdf",
        sha256=f"sha256:{hashlib.sha256(extra_pdf).hexdigest()}",
        byte_size=len(extra_pdf),
        page_count=1,
        page_count_method="pypdf",
        page_count_verified=True,
        tool_name="typst",
        tool_version=pdf_ver,
        font_family_used=pdf_font,
    )
    docx_rep = RenderArtifactReport(
        format=RenderFormat.DOCX,
        filename="cv_public.docx",
        sha256=f"sha256:{hashlib.sha256(docx_bytes).hexdigest()}",
        byte_size=len(docx_bytes),
        page_count=1,
        page_count_method="libreoffice_pdf",
        page_count_verified=True,
        tool_name="python-docx",
        tool_version=docx_ver,
        font_family_used=docx_font,
    )
    rr_extra = CVRenderResult(
        status="rendered",
        audience=CVAudience.PUBLIC,
        destination=PublicationDestination.PUBLIC_CV,
        template_id=tmpl.template_id,
        template_version=tmpl.template_version,
        template_digest=tmpl.template_digest(),
        artifacts=[pdf_rep_extra, docx_rep],
        parity_ok=True,
        rendered_at=_TS,
    )
    # 0-page converted PDF rejected
    monkeypatch.setattr(
        qa_art,
        "convert_docx_to_pdf_for_page_check",
        lambda *_a, **_kw: (zero_pdf, "7.6", []),
    )
    z_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=rr_extra,
        pdf_bytes=extra_pdf,
        docx_bytes=docx_bytes,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert "pdf_unexpected_visible_content" in z_res.finding_codes
    assert "docx_converted_pdf_empty" in z_res.finding_codes

    # 2-page converted PDF exceeds max_pages=1 AND missing declared page_count rejected
    pdf_rep_none = pdf_rep_extra.model_copy(
        update={
            "sha256": f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}",
            "byte_size": len(pdf_bytes),
            "page_count": None,
        }
    )
    docx_rep_none = docx_rep.model_copy(update={"page_count": None})
    rr_none = rr_extra.model_copy(update={"artifacts": [pdf_rep_none, docx_rep_none]})
    monkeypatch.setattr(
        qa_art,
        "convert_docx_to_pdf_for_page_check",
        lambda *_a, **_kw: (two_page_pdf, "7.6", []),
    )
    n_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=rr_none,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        intent=QACandidateIntent.CV_RELEASE,
    )
    assert "pdf_declared_page_count_missing" in n_res.finding_codes
    assert "docx_declared_page_count_missing" in n_res.finding_codes
    assert "docx_page_limit_exceeded" in n_res.finding_codes
