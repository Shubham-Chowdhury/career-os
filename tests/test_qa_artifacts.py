"""Group D tests: actual PDF and DOCX artifact-byte integrity verification."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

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
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.enums import PublicationDestination
from careeros.qa.artifacts import run_artifact_integrity_gate
from careeros.qa.models import QAGateStatus

_TS = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)


def test_artifact_gate_none_inputs_passes() -> None:
    res, surfs, digs = run_artifact_integrity_gate(view=None, template=None, render_result=None)
    assert res.status == QAGateStatus.PASS
    assert surfs == {}
    assert digs == {}


def test_artifact_gate_missing_context_fails_closed() -> None:
    res, _, _ = run_artifact_integrity_gate(
        view=None, template=None, render_result=None, pdf_bytes=b"%PDF-1.4"
    )
    assert res.status == QAGateStatus.FAIL
    assert "artifact_missing_verification_context" in res.finding_codes


def test_real_rendered_pdf_and_docx_verify_and_detect_tampering() -> None:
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
    pdf_report = RenderArtifactReport(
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
    docx_report = RenderArtifactReport(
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
    render_res = CVRenderResult(
        status="rendered",
        audience=CVAudience.PUBLIC,
        destination=PublicationDestination.PUBLIC_CV,
        template_id=tmpl.template_id,
        template_version=tmpl.template_version,
        template_digest=tmpl.template_digest(),
        artifacts=[pdf_report, docx_report],
        parity_ok=True,
        rendered_at=_TS,
    )

    ok_res, surfs, digs = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=render_res,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
    )
    assert ok_res.status == QAGateStatus.PASS
    assert "cv.pdf.text" in surfs and "cv.docx.text" in surfs
    assert digs["pdf"] == f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"
    assert digs["docx"] == f"sha256:{hashlib.sha256(docx_bytes).hexdigest()}"

    # Modified / corrupt PDF and DOCX bytes fail closed
    tampered_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=render_res,
        pdf_bytes=b"corrupt pdf bytes",
        docx_bytes=b"corrupt docx bytes",
    )
    assert tampered_res.status == QAGateStatus.FAIL
    assert "pdf_byte_size_mismatch" in tampered_res.finding_codes
    assert "pdf_sha256_mismatch" in tampered_res.finding_codes
    assert "docx_byte_size_mismatch" in tampered_res.finding_codes
    assert "docx_sha256_mismatch" in tampered_res.finding_codes

    # Unverified DOCX page count fails closed when required
    unver_docx = RenderArtifactReport(
        **{
            **docx_report.model_dump(),
            "page_count_verified": False,
            "page_count_method": "unverified",
        }
    )
    unver_rr = render_res.model_copy(update={"artifacts": [pdf_report, unver_docx]})
    u_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=unver_rr,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
    )
    assert u_res.status == QAGateStatus.FAIL
    assert "docx_page_count_unverified" in u_res.finding_codes

    # Missing artifact reports and non-rendered status fail closed
    empty_rr = render_res.model_copy(update={"status": "blocked", "artifacts": []})
    e_res, _, _ = run_artifact_integrity_gate(
        view=view,
        template=tmpl,
        render_result=empty_rr,
        pdf_bytes=b"",
        docx_bytes=b"",
    )
    assert e_res.status == QAGateStatus.FAIL
    assert "artifact_render_not_succeeded" in e_res.finding_codes
    assert "pdf_missing_artifact_report" in e_res.finding_codes
    assert "docx_missing_artifact_report" in e_res.finding_codes
    assert RenderFormat.PDF.value == "pdf"
