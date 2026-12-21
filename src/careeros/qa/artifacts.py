"""Actual PDF/DOCX byte integrity, pagination & content equivalence (`QA-004`, `MOD-07`)."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from io import BytesIO

from docx import Document
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from careeros.cv.models import CVTemplateConfig, RendererSafeCVDocument
from careeros.cv.render_docx import convert_docx_to_pdf_for_page_check
from careeros.cv.render_models import (
    CVRenderResult,
    RenderArtifactReport,
    RenderFormat,
    RenderLimits,
)
from careeros.cv.render_validation import (
    normalize_for_parity,
    validate_docx_artifact,
    validate_pdf_artifact,
    verify_cross_format_parity,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.qa.models import QACandidateIntent, QAFinding, QAGateResult, QAGateStatus, QASeverity

_WORD_RE = re.compile(r"[^\s,;:|()\[\]{}•·—–]+")
_REQUIRED_CV_FORMATS: tuple[RenderFormat, ...] = (RenderFormat.PDF, RenderFormat.DOCX)


def _tokenize_ordered(raw_text: str) -> list[str]:
    """Unicode-aware ordered tokenization preserving numbers, negation, and single chars."""
    norm = normalize_for_parity(raw_text)
    tokens: list[str] = []
    for tok in _WORD_RE.findall(norm):
        cleaned = tok.strip(".,'\"")
        if not cleaned or cleaned in {"-", "*"}:
            continue
        tokens.append(cleaned)
    return tokens


def _extract_expected_segments(
    view: RendererSafeCVDocument,
    template: CVTemplateConfig,
) -> list[str]:
    """Build expected ordered visible text segments from the renderer-safe view."""
    parts: list[str] = [view.contact.full_name]
    if view.contact.headline:
        parts.append(view.contact.headline)
    parts.extend(view.contact.emails)
    if view.contact.phone:
        parts.append(view.contact.phone)
    for label, url in view.contact.links.items():
        parts.append(label)
        parts.append(url)
    for sec in view.sections:
        heading = sec.heading.upper() if template.heading_style == "uppercase" else sec.heading
        parts.append(heading)
        for ent in sec.entries:
            parts.append(ent.title)
            if ent.subtitle:
                parts.append(ent.subtitle)
            if ent.status_badge:
                parts.append(ent.status_badge)
            if ent.date_range:
                parts.append(ent.date_range)
            if ent.url:
                parts.append(ent.url)
            parts.extend(ent.extra_urls)
            if ent.description:
                parts.append(ent.description)
            parts.extend(ent.tags)
            for bul in ent.bullets:
                parts.append(bul.text)
    return parts


def _find_token_subsequence(
    haystack: list[str],
    needle: list[str],
    start: int,
) -> int:
    """Return index of exact contiguous token subsequence in haystack, or -1."""
    n_len = len(needle)
    limit = len(haystack) - n_len + 1
    for idx in range(start, limit):
        if haystack[idx : idx + n_len] == needle:
            return idx
    return -1


def _find_unexpected_visible_tokens(
    extracted_text: str,
    view: RendererSafeCVDocument,
    template: CVTemplateConfig,
) -> list[str]:
    """Return unexpected Unicode/single-char tokens or missing/out-of-order token sequences."""
    expected_segments = _extract_expected_segments(view, template)
    expected_bag: Counter[str] = Counter()
    for seg in expected_segments:
        for tok in _tokenize_ordered(seg):
            expected_bag[tok] += 1

    actual_tokens = _tokenize_ordered(extracted_text)
    unexpected: list[str] = []
    for tok in actual_tokens:
        if expected_bag[tok] > 0:
            expected_bag[tok] -= 1
        else:
            unexpected.append(tok)

    if unexpected:
        return sorted(set(unexpected))

    # Exact token-boundary ordered subsequence check (including single-token fields)
    cursor = 0
    for seg in expected_segments:
        seg_toks = _tokenize_ordered(seg)
        if not seg_toks:
            continue
        pos = _find_token_subsequence(actual_tokens, seg_toks, cursor)
        if pos == -1:
            if seg_toks[0].startswith("https://"):
                continue
            return [f"order_or_missing:{seg_toks[0]}"]
        cursor = pos + len(seg_toks)
    return []


def _verify_docx_physical_pagination(
    docx_bytes: bytes,
    docx_report: RenderArtifactReport,
    template: CVTemplateConfig,
    limits: RenderLimits,
) -> tuple[int | None, list[QAFinding]]:
    """Independently convert structurally validated DOCX via LibreOffice and count PDF pages."""
    findings: list[QAFinding] = []
    conv_pdf, _, conv_errs = convert_docx_to_pdf_for_page_check(
        docx_bytes, timeout_seconds=limits.render_timeout_seconds
    )
    if conv_pdf is None or conv_errs:
        findings.append(
            QAFinding(
                code="docx_physical_pagination_unavailable",
                severity=QASeverity.CRITICAL,
                location="artifacts.docx.pagination",
                requirement_id="REQ-CON-010",
                detail="Independent DOCX-to-PDF conversion failed or converter is unavailable.",
            )
        )
        return None, findings

    try:
        actual_pages = len(PdfReader(BytesIO(conv_pdf)).pages)
    except (PdfReadError, ValueError, OSError):
        findings.append(
            QAFinding(
                code="docx_converted_pdf_invalid",
                severity=QASeverity.CRITICAL,
                location="artifacts.docx.pagination",
                requirement_id="REQ-CON-010",
                detail="Converted DOCX pagination PDF could not be parsed.",
            )
        )
        return None, findings

    if actual_pages < 1:
        findings.append(
            QAFinding(
                code="docx_converted_pdf_empty",
                severity=QASeverity.CRITICAL,
                location="artifacts.docx.pagination",
                requirement_id="REQ-CON-010",
                detail="Converted DOCX pagination PDF contains zero pages.",
            )
        )
        return None, findings

    if docx_report.page_count is None:
        findings.append(
            QAFinding(
                code="docx_declared_page_count_missing",
                severity=QASeverity.CRITICAL,
                location="artifacts.docx.pagination",
                requirement_id="REQ-CON-010",
                detail="DOCX RenderArtifactReport is missing declared page_count.",
            )
        )
    elif actual_pages != docx_report.page_count:
        findings.append(
            QAFinding(
                code="docx_page_count_mismatch",
                severity=QASeverity.CRITICAL,
                location="artifacts.docx.pagination",
                requirement_id="REQ-CON-010",
                detail="Declared DOCX page count does not match actual LibreOffice page count.",
            )
        )
    if actual_pages > template.max_pages:
        findings.append(
            QAFinding(
                code="docx_page_limit_exceeded",
                severity=QASeverity.CRITICAL,
                location="artifacts.docx.pagination",
                requirement_id="REQ-CON-010",
                detail="Actual physical DOCX page count exceeds template.max_pages.",
            )
        )
    return actual_pages, findings


def run_artifact_integrity_gate(
    *,
    view: RendererSafeCVDocument | None,
    template: CVTemplateConfig | None,
    render_result: CVRenderResult | None,
    pdf_bytes: bytes | None = None,
    docx_bytes: bytes | None = None,
    limits: RenderLimits | None = None,
    intent: QACandidateIntent = QACandidateIntent.CV_RELEASE,
    require_verified_docx_page_count: bool = True,
) -> tuple[QAGateResult, dict[str, str], dict[str, Sha256Digest]]:
    """Independently verify physical PDF/DOCX bytes, pagination, and content equivalence."""
    eff_limits = limits or RenderLimits()
    extracted_surfaces: dict[str, str] = {}
    actual_digests: dict[str, Sha256Digest] = {}

    if intent == QACandidateIntent.PORTFOLIO_ONLY:
        if pdf_bytes is not None or docx_bytes is not None or render_result is not None:
            return (
                QAGateResult(
                    gate_id="qa_artifact_byte_integrity",
                    status=QAGateStatus.FAIL,
                    severity=QASeverity.CRITICAL,
                    finding_codes=["artifact_unexpected_for_portfolio_only"],
                    findings=[
                        QAFinding(
                            code="artifact_unexpected_for_portfolio_only",
                            severity=QASeverity.CRITICAL,
                            location="artifacts",
                            requirement_id="REQ-CON-010",
                            detail="Unexpected CV artifacts supplied for portfolio-only candidate.",
                        )
                    ],
                    requirement_ids=["REQ-CON-010"],
                ),
                extracted_surfaces,
                actual_digests,
            )
        return (
            QAGateResult(
                gate_id="qa_artifact_byte_integrity",
                status=QAGateStatus.PASS,
                severity=QASeverity.INFO,
                requirement_ids=["REQ-CON-010"],
                details={"artifacts_not_applicable": "portfolio_only"},
            ),
            extracted_surfaces,
            actual_digests,
        )

    if (
        intent == QACandidateIntent.SEMANTIC_PREVIEW
        and pdf_bytes is None
        and docx_bytes is None
        and render_result is None
    ):
        return (
            QAGateResult(
                gate_id="qa_artifact_byte_integrity",
                status=QAGateStatus.NOT_RUN,
                severity=QASeverity.HIGH,
                requirement_ids=["REQ-CON-010"],
                details={"preview_only": "true", "artifacts_present": "false"},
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
                detail="View, template, and render_result are required to verify artifacts.",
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

    # Reject duplicate format reports
    art_by_fmt: dict[RenderFormat, RenderArtifactReport] = {}
    for rep in render_result.artifacts:
        if rep.format in art_by_fmt:
            findings.append(
                QAFinding(
                    code="artifact_duplicate_format_report",
                    severity=QASeverity.CRITICAL,
                    location=f"artifacts.{rep.format.value}",
                    requirement_id="REQ-CON-010",
                    detail="Duplicate RenderArtifactReport detected for the same format.",
                )
            )
        else:
            art_by_fmt[rep.format] = rep

    # Require both PDF and DOCX for CV_RELEASE candidates
    supplied_bytes: dict[RenderFormat, bytes | None] = {
        RenderFormat.PDF: pdf_bytes,
        RenderFormat.DOCX: docx_bytes,
    }
    if intent == QACandidateIntent.CV_RELEASE:
        for req_fmt in _REQUIRED_CV_FORMATS:
            if supplied_bytes[req_fmt] is None:
                findings.append(
                    QAFinding(
                        code=f"{req_fmt.value}_artifact_missing",
                        severity=QASeverity.CRITICAL,
                        location=f"artifacts.{req_fmt.value}",
                        requirement_id="REQ-CON-010",
                        detail=f"Required {req_fmt.value.upper()} artifact bytes are missing.",
                    )
                )
            if req_fmt not in art_by_fmt:
                findings.append(
                    QAFinding(
                        code=f"{req_fmt.value}_missing_artifact_report",
                        severity=QASeverity.CRITICAL,
                        location=f"artifacts.{req_fmt.value}",
                        requirement_id="REQ-CON-010",
                        detail=f"Missing RenderArtifactReport for {req_fmt.value.upper()}.",
                    )
                )

    # Enforce report <-> bytes correspondence
    for rep_fmt in art_by_fmt:
        if supplied_bytes.get(rep_fmt) is None:
            findings.append(
                QAFinding(
                    code=f"{rep_fmt.value}_report_without_bytes",
                    severity=QASeverity.CRITICAL,
                    location=f"artifacts.{rep_fmt.value}",
                    requirement_id="REQ-CON-010",
                    detail="Artifact report present without actual artifact bytes.",
                )
            )

    pdf_text = ""
    docx_text = ""
    enforce_docx_pagination = (
        True if intent == QACandidateIntent.CV_RELEASE else require_verified_docx_page_count
    )
    observed_docx_pages: int | None = None

    if pdf_bytes is not None:
        actual_pdf_sha: Sha256Digest = f"sha256:{hashlib.sha256(pdf_bytes).hexdigest()}"
        actual_digests["pdf"] = actual_pdf_sha
        pdf_art = art_by_fmt.get(RenderFormat.PDF)
        if not pdf_bytes:
            findings.append(
                QAFinding(
                    code="pdf_empty_artifact",
                    severity=QASeverity.CRITICAL,
                    location="artifacts.pdf",
                    requirement_id="REQ-CON-010",
                    detail="PDF artifact bytes are empty.",
                )
            )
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
        pdf_val, pdf_text = validate_pdf_artifact(pdf_bytes, view, template, limits=eff_limits)
        extracted_surfaces["cv.pdf.text"] = pdf_text
        if pdf_art is not None:
            if pdf_val.page_count is None:
                findings.append(
                    QAFinding(
                        code="pdf_page_count_missing",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.pdf.pagination",
                        requirement_id="REQ-CON-010",
                        detail="PDF validation did not produce an observed page count.",
                    )
                )
            elif pdf_art.page_count is None:
                findings.append(
                    QAFinding(
                        code="pdf_declared_page_count_missing",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.pdf.pagination",
                        requirement_id="REQ-CON-010",
                        detail="PDF RenderArtifactReport is missing declared page_count.",
                    )
                )
            elif pdf_val.page_count != pdf_art.page_count:
                findings.append(
                    QAFinding(
                        code="pdf_page_count_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.pdf.pagination",
                        requirement_id="REQ-CON-010",
                        detail="Declared PDF page count differs from observed pypdf page count.",
                    )
                )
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
        if pdf_text:
            extra_pdf = _find_unexpected_visible_tokens(pdf_text, view, template)
            if extra_pdf:
                findings.append(
                    QAFinding(
                        code="pdf_unexpected_visible_content",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.pdf.content",
                        requirement_id="REQ-CON-010",
                        detail="PDF contains visible text absent from renderer-safe projection.",
                    )
                )

    if docx_bytes is not None:
        actual_docx_sha: Sha256Digest = f"sha256:{hashlib.sha256(docx_bytes).hexdigest()}"
        actual_digests["docx"] = actual_docx_sha
        docx_art = art_by_fmt.get(RenderFormat.DOCX)
        docx_safe_to_convert = bool(docx_bytes) and docx_art is not None
        if not docx_bytes:
            findings.append(
                QAFinding(
                    code="docx_empty_artifact",
                    severity=QASeverity.CRITICAL,
                    location="artifacts.docx",
                    requirement_id="REQ-CON-010",
                    detail="DOCX artifact bytes are empty.",
                )
            )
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
                docx_safe_to_convert = False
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
                docx_safe_to_convert = False
                findings.append(
                    QAFinding(
                        code="docx_sha256_mismatch",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx",
                        requirement_id="REQ-CON-010",
                        detail="Actual DOCX SHA-256 differs from RenderArtifactReport.",
                    )
                )

        # Structural & security validation MUST pass before invoking LibreOffice (FIX-003)
        pre_val, docx_text = validate_docx_artifact(docx_bytes, view, template, limits=eff_limits)
        extracted_surfaces["cv.docx.text"] = docx_text
        if pre_val.valid:
            try:
                if Document(BytesIO(docx_bytes)).tables:
                    docx_safe_to_convert = False
                    findings.append(
                        QAFinding(
                            code="docx_unexpected_table",
                            severity=QASeverity.CRITICAL,
                            location="artifacts.docx.content",
                            requirement_id="REQ-CON-010",
                            detail="Unexpected table detected inside DOCX candidate.",
                        )
                    )
            except Exception:
                docx_safe_to_convert = False
                findings.append(
                    QAFinding(
                        code="docx_structure_recheck_failed",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx.content",
                        requirement_id="REQ-CON-010",
                        detail="Unable to inspect DOCX table structure.",
                    )
                )
        else:
            docx_safe_to_convert = False
            for err in sorted(set(pre_val.errors)):
                findings.append(
                    QAFinding(
                        code=f"docx_{err.split(':', 1)[0]}",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx",
                        requirement_id="REQ-CON-010",
                        detail="Independent DOCX validation failed.",
                    )
                )
        if enforce_docx_pagination and docx_safe_to_convert and docx_art is not None:
            observed_docx_pages, pg_findings = _verify_docx_physical_pagination(
                docx_bytes, docx_art, template, eff_limits
            )
            findings.extend(pg_findings)
            if observed_docx_pages is not None:
                post_val, _ = validate_docx_artifact(
                    docx_bytes,
                    view,
                    template,
                    limits=eff_limits,
                    rendered_page_count=observed_docx_pages,
                )
                if not post_val.valid:
                    for err in sorted(set(post_val.errors)):
                        findings.append(
                            QAFinding(
                                code=f"docx_{err.split(':', 1)[0]}",
                                severity=QASeverity.CRITICAL,
                                location="artifacts.docx",
                                requirement_id="REQ-CON-010",
                                detail="Post-pagination DOCX validation failed.",
                            )
                        )
        if docx_text:
            extra_docx = _find_unexpected_visible_tokens(docx_text, view, template)
            if extra_docx:
                findings.append(
                    QAFinding(
                        code="docx_unexpected_visible_content",
                        severity=QASeverity.CRITICAL,
                        location="artifacts.docx.content",
                        requirement_id="REQ-CON-010",
                        detail="DOCX contains visible text absent from renderer-safe projection.",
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
    details: dict[str, str] = {"artifacts_verified": str(len(actual_digests))}
    if observed_docx_pages is not None:
        details["docx_page_count_method"] = "libreoffice_pdf"
        details["docx_page_count_observed"] = str(observed_docx_pages)
    return (
        QAGateResult(
            gate_id="qa_artifact_byte_integrity",
            status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
            severity=QASeverity.CRITICAL,
            finding_codes=sorted({f.code for f in findings}),
            findings=findings,
            requirement_ids=["REQ-CON-010", "REQ-SEC-002"],
            details=details,
        ),
        extracted_surfaces,
        actual_digests,
    )
