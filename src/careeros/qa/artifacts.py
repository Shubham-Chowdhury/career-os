"""Actual PDF and DOCX artifact-byte integrity verification (`QA-004`, `MOD-07`)."""

from __future__ import annotations

import hashlib

from careeros.cv.models import CVTemplateConfig, RendererSafeCVDocument
from careeros.cv.render_models import CVRenderResult, RenderFormat, RenderLimits
from careeros.cv.render_validation import (
    validate_docx_artifact,
    validate_pdf_artifact,
    verify_cross_format_parity,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.qa.models import QAFinding, QAGateResult, QAGateStatus, QASeverity


def run_artifact_integrity_gate(
    *,
    view: RendererSafeCVDocument | None,
    template: CVTemplateConfig | None,
    render_result: CVRenderResult | None,
    pdf_bytes: bytes | None = None,
    docx_bytes: bytes | None = None,
    limits: RenderLimits | None = None,
    require_verified_docx_page_count: bool = True,
) -> tuple[QAGateResult, dict[str, str], dict[str, Sha256Digest]]:
    """Reopen and independently verify actual PDF/DOCX bytes without trusting report claims."""
    extracted_surfaces: dict[str, str] = {}
    actual_digests: dict[str, Sha256Digest] = {}

    if pdf_bytes is None and docx_bytes is None and render_result is None:
        return (
            QAGateResult(
                gate_id="qa_artifact_byte_integrity",
                status=QAGateStatus.PASS,
                severity=QASeverity.INFO,
                requirement_ids=["REQ-CON-010"],
                details={"artifacts_present": "false"},
            ),
            extracted_surfaces,
            actual_digests,
        )

    findings: list[QAFinding] = []
    if view is None or template is None or render_result is None:
        findings.append(
            QAFinding(
                code="artifact_missing_verification_context",
                severity=QASeverity.CRITICAL,
                location="artifacts",
                requirement_id="REQ-CON-010",
                detail="View, template, and render_result are required to verify artifact bytes.",
            )
        )
        return (
            QAGateResult(
                gate_id="qa_artifact_byte_integrity",
                status=QAGateStatus.FAIL,
                severity=QASeverity.CRITICAL,
                finding_codes=["artifact_missing_verification_context"],
                findings=findings,
                requirement_ids=["REQ-CON-010"],
            ),
            extracted_surfaces,
            actual_digests,
        )

    pdf_text = ""
    docx_text = ""
    art_by_fmt = {a.format: a for a in render_result.artifacts}

    if render_result.status != "rendered":
        findings.append(
            QAFinding(
                code="artifact_render_not_succeeded",
                severity=QASeverity.CRITICAL,
                location="artifacts.render_result",
                requirement_id="REQ-CON-010",
                detail="CVRenderResult status is not rendered.",
            )
        )

    if pdf_bytes is not None:
        actual_pdf_sha: Sha256Digest = f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"
        actual_digests["pdf"] = actual_pdf_sha
        pdf_art = art_by_fmt.get(RenderFormat.PDF)
        if pdf_art is None:
            findings.append(
                QAFinding(
                    code="pdf_missing_artifact_report",
                    severity=QASeverity.CRITICAL,
                    location="artifacts.pdf",
                    requirement_id="REQ-CON-010",
                    detail="PDF bytes supplied without matching RenderArtifactReport.",
                )
            )
        else:
            if len(pdf_bytes) != pdf_art.byte_size:
                findings.append(
                    QAFinding(
                        code="pdf_byte_size_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.pdf",
                        requirement_id="REQ-CON-010",
                        detail="Actual PDF byte length differs from RenderArtifactReport.",
                    )
                )
            if actual_pdf_sha != pdf_art.sha256:
                findings.append(
                    QAFinding(
                        code="pdf_sha256_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.pdf",
                        requirement_id="REQ-CON-010",
                        detail="Actual PDF SHA-256 differs from RenderArtifactReport.",
                    )
                )
        pdf_val, pdf_text = validate_pdf_artifact(pdf_bytes, view, template, limits=limits)
        extracted_surfaces["cv.pdf.text"] = pdf_text
        if not pdf_val.valid:
            for err in sorted(set(pdf_val.errors)):
                findings.append(
                    QAFinding(
                        code=f"pdf_{err.split(':', 1)[0]}",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.pdf",
                        requirement_id="REQ-CON-010",
                        detail="Independent PDF validation failed.",
                    )
                )

    if docx_bytes is not None:
        actual_docx_sha: Sha256Digest = f"sha256:{hashlib.sha256(docx_bytes).hexdigest()}"
        actual_digests["docx"] = actual_docx_sha
        docx_art = art_by_fmt.get(RenderFormat.DOCX)
        if docx_art is None:
            findings.append(
                QAFinding(
                    code="docx_missing_artifact_report",
                    severity=QASeverity.CRITICAL,
                    location="artifacts.docx",
                    requirement_id="REQ-CON-010",
                    detail="DOCX bytes supplied without matching RenderArtifactReport.",
                )
            )
        else:
            if len(docx_bytes) != docx_art.byte_size:
                findings.append(
                    QAFinding(
                        code="docx_byte_size_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx",
                        requirement_id="REQ-CON-010",
                        detail="Actual DOCX byte length differs from RenderArtifactReport.",
                    )
                )
            if actual_docx_sha != docx_art.sha256:
                findings.append(
                    QAFinding(
                        code="docx_sha256_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx",
                        requirement_id="REQ-CON-010",
                        detail="Actual DOCX SHA-256 differs from RenderArtifactReport.",
                    )
                )
            if require_verified_docx_page_count and (
                not docx_art.page_count_verified or docx_art.page_count_method == "unverified"
            ):
                findings.append(
                    QAFinding(
                        code="docx_page_count_unverified",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx",
                        requirement_id="REQ-CON-010",
                        detail="Independent physical DOCX page-count verification is missing.",
                    )
                )
        docx_val, docx_text = validate_docx_artifact(docx_bytes, view, template, limits=limits)
        extracted_surfaces["cv.docx.text"] = docx_text
        if not docx_val.valid:
            for err in sorted(set(docx_val.errors)):
                findings.append(
                    QAFinding(
                        code=f"docx_{err.split(':', 1)[0]}",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx",
                        requirement_id="REQ-CON-010",
                        detail="Independent DOCX validation failed.",
                    )
                )

    if pdf_bytes is not None and docx_bytes is not None and pdf_text and docx_text:
        parity_ok, parity_errs = verify_cross_format_parity(
            view, pdf_text=pdf_text, docx_text=docx_text
        )
        if not parity_ok:
            for err in sorted(set(parity_errs)):
                findings.append(
                    QAFinding(
                        code=f"parity_{err.split(':', 1)[0]}",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.parity",
                        requirement_id="REQ-CON-010",
                        detail="PDF and DOCX cross-format parity check failed.",
                    )
                )

    findings.sort(key=lambda f: (f.location, f.code))
    return (
        QAGateResult(
            gate_id="qa_artifact_byte_integrity",
            status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
            severity=QASeverity.CRITICAL,
            finding_codes=sorted({f.code for f in findings}),
            findings=findings,
            requirement_ids=["REQ-CON-010", "REQ-SEC-002"],
            details={"artifacts_verified": str(len(actual_digests))},
        ),
        extracted_surfaces,
        actual_digests,
    )
