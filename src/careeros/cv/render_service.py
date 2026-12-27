"""High-level CV rendering, pagination, validation, and atomic export service (`MOD-06A`)."""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from careeros.cv.budget import _is_entry_mandatory, _is_section_mandatory
from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVBullet,
    CVContentDocument,
    CVEntry,
    CVGenerationRequest,
    CVGenerationResult,
    CVSection,
    CVSectionKind,
    CVTemplateConfig,
)
from careeros.cv.render_docx import convert_docx_to_pdf_for_page_check, render_docx_bytes
from careeros.cv.render_models import (
    DEFAULT_TEMPLATE_RESOURCE,
    CVRenderResult,
    CVRenderTrimDecision,
    RenderArtifactReport,
    RenderFormat,
    RenderLimits,
)
from careeros.cv.render_pdf import load_packaged_typst_template, render_pdf_bytes
from careeros.cv.render_validation import (
    validate_docx_artifact,
    validate_pdf_artifact,
    verify_cross_format_parity,
)
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.cv.validation import strip_to_renderer_safe, validate_cv_document
from careeros.errors import CVRenderingError
from careeros.intelligence.models import GroundedInferenceResult
from careeros.knowledge.enums import PublicationDestination
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.models import RankingResult


def _sha256_bytes(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _select_next_trim_victim(
    doc: CVContentDocument,
    budget_mandatory_sections: list[CVSectionKind],
) -> tuple[CVContentDocument, CVRenderTrimDecision] | None:
    """Deterministically remove one lowest-priority optional bullet or entry."""
    working = [
        sec.model_copy(
            update={
                "entries": [
                    ent.model_copy(update={"bullets": list(ent.bullets)}) for ent in sec.entries
                ]
            }
        )
        for sec in doc.sections
    ]

    # Prefer trimming optional bullets first (keeping >= 1 bullet per project entry)
    cand_bullets: list[tuple[int, str, CVSection, CVEntry, CVBullet]] = []
    for sec in working:
        for ent in sec.entries:
            if len(ent.bullets) <= 1 and sec.section == CVSectionKind.PROJECTS:
                continue
            for bul in ent.bullets:
                if not bul.mandatory and not bul.locked:
                    cand_bullets.append((bul.priority, bul.bullet_id, sec, ent, bul))

    if cand_bullets:
        cand_bullets.sort(key=lambda item: (item[0], item[1]))
        _, bid, sec, ent, bul = cand_bullets[0]
        ent.bullets.remove(bul)
        new_sections = [s for s in working if s.entries]
        updated = doc.model_copy(update={"sections": new_sections})
        signed = updated.model_copy(update={"semantic_digest": updated.compute_semantic_digest()})
        return (
            signed,
            CVRenderTrimDecision(
                attempt=1,
                item_id=bid,
                item_kind="bullet",
                section=sec.section,
                reason="pdf_page_overflow_optional_bullet",
            ),
        )

    # Next trim optional entries (never removing final entry of mandatory sections)
    from careeros.cv.models import ContentBudgetPolicy

    temp_policy = ContentBudgetPolicy(mandatory_sections=budget_mandatory_sections)
    cand_entries: list[tuple[int, str, CVSection, CVEntry]] = []
    for sec in working:
        sec_mand = _is_section_mandatory(sec, temp_policy)
        if sec_mand and len(sec.entries) <= 1:
            continue
        for ent in sec.entries:
            if not _is_entry_mandatory(ent):
                cand_entries.append((ent.priority, ent.entry_id, sec, ent))

    if cand_entries:
        cand_entries.sort(key=lambda item: (item[0], item[1]))
        _, eid, sec, ent = cand_entries[0]
        sec.entries.remove(ent)
        new_sections = [s for s in working if s.entries]
        updated = doc.model_copy(update={"sections": new_sections})
        signed = updated.model_copy(update={"semantic_digest": updated.compute_semantic_digest()})
        return (
            signed,
            CVRenderTrimDecision(
                attempt=1,
                item_id=eid,
                item_kind="entry",
                section=sec.section,
                reason="pdf_page_overflow_optional_entry",
            ),
        )

    return None


def _atomic_write_bytes(target_path: Path, data: bytes) -> None:
    """Write bytes atomically via temp file in the same directory and os.replace."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target_path.parent), prefix=".careeros_tmp_")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(target_path))
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _blocked_result(
    *,
    audience: CVAudience,
    destination: PublicationDestination,
    template: CVTemplateConfig,
    template_digest: str,
    blockers: list[str],
    rendered_at: datetime,
    source_digest: str | None = None,
    pagination_attempts: int = 0,
    trimmed_items: list[CVRenderTrimDecision] | None = None,
    warnings: list[str] | None = None,
) -> CVRenderResult:
    return CVRenderResult(
        status="blocked",
        audience=audience,
        destination=destination,
        template_id=template.template_id,
        template_version=template.template_version,
        template_digest=template_digest,
        template_config_digest=template.template_digest(),
        source_semantic_digest=source_digest,
        pagination_attempts=pagination_attempts,
        trimmed_items=trimmed_items or [],
        warnings=warnings or [],
        blockers=sorted(set(blockers)),
        rendered_at=rendered_at,
    )


def render_cv_documents(
    snapshot: KnowledgeSnapshot,
    generation_request: CVGenerationRequest,
    cv_result: CVGenerationResult,
    *,
    output_dir: Path,
    formats: tuple[RenderFormat, ...] = (RenderFormat.PDF, RenderFormat.DOCX),
    limits: RenderLimits | None = None,
    owner_contact_policy: ContactDisclosurePolicy | None = None,
    ranking_result: RankingResult | None = None,
    grounded_results: list[GroundedInferenceResult] | None = None,
    typst_bin: str | None = None,
    verify_docx_pagination: bool = True,
    allow_font_fallback: bool = True,
    rendered_at: datetime | None = None,
    template_resource: str = DEFAULT_TEMPLATE_RESOURCE,
) -> CVRenderResult:
    """Re-verify authorization, paginate, render PDF/DOCX, validate, and export atomically."""
    eff_limits = limits or RenderLimits()
    eff_now = rendered_at or datetime.now(UTC)
    template = generation_request.template
    try:
        _, template_digest = load_packaged_typst_template(template_resource)
    except CVRenderingError as exc:
        return _blocked_result(
            audience=generation_request.audience,
            destination=cv_result.destination,
            template=template,
            template_digest=f"sha256:{'0' * 64}",
            blockers=[exc.code],
            rendered_at=eff_now,
        )

    # Trusted rendering boundary: NEVER trust caller-supplied status="ready" alone.
    reverified = generate_cv_candidate(
        snapshot,
        generation_request,
        owner_contact_policy=owner_contact_policy,
        ranking_result=ranking_result,
        grounded_results=grounded_results,
    )
    if (
        cv_result.status != "ready"
        or cv_result.document is None
        or cv_result.renderer_safe_document is None
    ):
        return _blocked_result(
            audience=generation_request.audience,
            destination=reverified.destination,
            template=template,
            template_digest=template_digest,
            blockers=["cv_candidate_not_ready"],
            rendered_at=eff_now,
        )
    if reverified.status != "ready" or reverified.document is None:
        return _blocked_result(
            audience=generation_request.audience,
            destination=reverified.destination,
            template=template,
            template_digest=template_digest,
            blockers=list(reverified.blockers) or ["reverification_failed"],
            rendered_at=eff_now,
        )
    if cv_result.semantic_digest != reverified.semantic_digest:
        return _blocked_result(
            audience=generation_request.audience,
            destination=reverified.destination,
            template=template,
            template_digest=template_digest,
            source_digest=reverified.semantic_digest,
            blockers=["cv_semantic_digest_mismatch"],
            rendered_at=eff_now,
        )
    if cv_result.renderer_safe_document != reverified.renderer_safe_document:
        return _blocked_result(
            audience=generation_request.audience,
            destination=reverified.destination,
            template=template,
            template_digest=template_digest,
            source_digest=reverified.semantic_digest,
            blockers=["renderer_safe_projection_tampered"],
            rendered_at=eff_now,
        )

    # Reject unsafe output path inside source tree root checks or non-directory targets
    if output_dir.exists() and not output_dir.is_dir():
        return _blocked_result(
            audience=generation_request.audience,
            destination=reverified.destination,
            template=template,
            template_digest=template_digest,
            source_digest=reverified.semantic_digest,
            blockers=["output_dir_not_directory"],
            rendered_at=eff_now,
        )

    if not formats:
        return _blocked_result(
            audience=generation_request.audience,
            destination=reverified.destination,
            template=template,
            template_digest=template_digest,
            source_digest=reverified.semantic_digest,
            blockers=["no_render_formats_requested"],
            rendered_at=eff_now,
        )

    source_doc = reverified.document
    working_doc = source_doc.model_copy(deep=True)
    trim_log: list[CVRenderTrimDecision] = []
    warnings: list[str] = []
    deadline = time.monotonic() + eff_limits.max_wall_clock_seconds
    attempts = 0
    final_pdf_bytes: bytes | None = None
    final_pdf_ver = ""
    final_pdf_font = ""
    final_pdf_text = ""
    final_pdf_val = None
    final_docx_bytes: bytes | None = None
    final_docx_ver = ""
    final_docx_font = ""
    final_docx_text = ""
    final_docx_val = None
    final_docx_pages: int | None = None
    final_docx_method: str = "unverified"
    final_docx_verified = False

    while True:
        if time.monotonic() > deadline:
            return _blocked_result(
                audience=generation_request.audience,
                destination=reverified.destination,
                template=template,
                template_digest=template_digest,
                source_digest=source_doc.semantic_digest,
                pagination_attempts=attempts,
                trimmed_items=trim_log,
                warnings=warnings,
                blockers=["render_wall_clock_budget_exceeded"],
                rendered_at=eff_now,
            )
        attempts += 1
        if attempts > eff_limits.max_pagination_attempts:
            return _blocked_result(
                audience=generation_request.audience,
                destination=reverified.destination,
                template=template,
                template_digest=template_digest,
                source_digest=source_doc.semantic_digest,
                pagination_attempts=attempts - 1,
                trimmed_items=trim_log,
                warnings=warnings,
                blockers=["pagination_attempt_limit_exceeded"],
                rendered_at=eff_now,
            )

        val_report = validate_cv_document(
            working_doc,
            expected_snapshot_digest=source_doc.snapshot_digest,
            budget=generation_request.budget,
            ranking_result=ranking_result,
            locked_bullet_digests=generation_request.locked_bullet_digests,
        )
        if not val_report.valid:
            return _blocked_result(
                audience=generation_request.audience,
                destination=reverified.destination,
                template=template,
                template_digest=template_digest,
                source_digest=source_doc.semantic_digest,
                pagination_attempts=attempts,
                trimmed_items=trim_log,
                warnings=warnings,
                blockers=list(val_report.errors),
                rendered_at=eff_now,
            )

        view = strip_to_renderer_safe(working_doc)
        overflow = False

        if RenderFormat.PDF in formats:
            try:
                pdf_b, pdf_ver, pdf_font, pdf_warn = render_pdf_bytes(
                    view,
                    template,
                    limits=eff_limits,
                    typst_bin=typst_bin,
                    allow_font_fallback=allow_font_fallback,
                    template_resource=template_resource,
                )
            except CVRenderingError as exc:
                return _blocked_result(
                    audience=generation_request.audience,
                    destination=reverified.destination,
                    template=template,
                    template_digest=template_digest,
                    source_digest=source_doc.semantic_digest,
                    pagination_attempts=attempts,
                    trimmed_items=trim_log,
                    warnings=warnings,
                    blockers=[exc.code],
                    rendered_at=eff_now,
                )
            warnings.extend(w for w in pdf_warn if w not in warnings)
            pdf_val, pdf_txt = validate_pdf_artifact(pdf_b, view, template, limits=eff_limits)
            final_pdf_bytes, final_pdf_ver, final_pdf_font = pdf_b, pdf_ver, pdf_font
            final_pdf_val, final_pdf_text = pdf_val, pdf_txt
            if pdf_val.page_count is not None and pdf_val.page_count > template.max_pages:
                overflow = True

        if RenderFormat.DOCX in formats and not overflow:
            try:
                docx_b, docx_ver, docx_font, docx_warn = render_docx_bytes(
                    view,
                    template,
                    limits=eff_limits,
                    allow_font_fallback=allow_font_fallback,
                )
            except CVRenderingError as exc:
                return _blocked_result(
                    audience=generation_request.audience,
                    destination=reverified.destination,
                    template=template,
                    template_digest=template_digest,
                    source_digest=source_doc.semantic_digest,
                    pagination_attempts=attempts,
                    trimmed_items=trim_log,
                    warnings=warnings,
                    blockers=[exc.code],
                    rendered_at=eff_now,
                )
            warnings.extend(w for w in docx_warn if w not in warnings)
            docx_pages: int | None = None
            docx_method = "unverified"
            docx_verified = False
            if verify_docx_pagination:
                lo_pdf, _, lo_warn = convert_docx_to_pdf_for_page_check(
                    docx_b, timeout_seconds=eff_limits.render_timeout_seconds
                )
                warnings.extend(w for w in lo_warn if w not in warnings)
                if lo_pdf is not None:
                    from io import BytesIO

                    from pypdf import PdfReader

                    try:
                        docx_pages = len(PdfReader(BytesIO(lo_pdf)).pages)
                        docx_method = "libreoffice_pdf"
                        docx_verified = True
                    except Exception:
                        warnings.append("docx_pagination_unverified:converted_pdf_unreadable")
            docx_val, docx_txt = validate_docx_artifact(
                docx_b,
                view,
                template,
                limits=eff_limits,
                rendered_page_count=docx_pages,
            )
            final_docx_bytes, final_docx_ver, final_docx_font = docx_b, docx_ver, docx_font
            final_docx_val, final_docx_text = docx_val, docx_txt
            final_docx_pages = docx_pages
            final_docx_method = docx_method
            final_docx_verified = docx_verified
            if docx_pages is not None and docx_pages > template.max_pages:
                overflow = True

        if not overflow:
            break

        prev_digest = working_doc.semantic_digest
        trimmed = _select_next_trim_victim(
            working_doc, generation_request.budget.mandatory_sections
        )
        if trimmed is None:
            return _blocked_result(
                audience=generation_request.audience,
                destination=reverified.destination,
                template=template,
                template_digest=template_digest,
                source_digest=source_doc.semantic_digest,
                pagination_attempts=attempts,
                trimmed_items=trim_log,
                warnings=warnings,
                blockers=["mandatory_content_exceeds_page_limit"],
                rendered_at=eff_now,
            )
        next_doc, decision = trimmed
        if next_doc.semantic_digest == prev_digest:
            return _blocked_result(
                audience=generation_request.audience,
                destination=reverified.destination,
                template=template,
                template_digest=template_digest,
                source_digest=source_doc.semantic_digest,
                pagination_attempts=attempts,
                trimmed_items=trim_log,
                warnings=warnings,
                blockers=["pagination_no_progress"],
                rendered_at=eff_now,
            )
        trim_log.append(decision.model_copy(update={"attempt": attempts}))
        working_doc = next_doc

    # Check validations & cross-format parity before writing ANY artifact
    val_reports = []
    blockers: list[str] = []
    if final_pdf_val is not None:
        val_reports.append(final_pdf_val)
        if not final_pdf_val.valid:
            blockers.extend(final_pdf_val.errors)
    if final_docx_val is not None:
        val_reports.append(final_docx_val)
        if not final_docx_val.valid:
            blockers.extend(final_docx_val.errors)

    parity_ok = True
    if RenderFormat.PDF in formats and RenderFormat.DOCX in formats:
        final_view = strip_to_renderer_safe(working_doc)
        parity_ok, parity_errs = verify_cross_format_parity(
            final_view, pdf_text=final_pdf_text, docx_text=final_docx_text
        )
        if not parity_ok:
            blockers.extend(parity_errs)

    if blockers:
        return _blocked_result(
            audience=generation_request.audience,
            destination=reverified.destination,
            template=template,
            template_digest=template_digest,
            source_digest=source_doc.semantic_digest,
            pagination_attempts=attempts,
            trimmed_items=trim_log,
            warnings=warnings,
            blockers=blockers,
            rendered_at=eff_now,
        )

    # Atomic writes ONLY after full validation succeeds
    prefix = f"cv_{generation_request.audience.value}"
    artifacts: list[RenderArtifactReport] = []
    if RenderFormat.PDF in formats and final_pdf_bytes is not None and final_pdf_val is not None:
        pdf_name = f"{prefix}.pdf"
        _atomic_write_bytes(output_dir / pdf_name, final_pdf_bytes)
        artifacts.append(
            RenderArtifactReport(
                format=RenderFormat.PDF,
                filename=pdf_name,
                sha256=_sha256_bytes(final_pdf_bytes),
                byte_size=len(final_pdf_bytes),
                page_count=final_pdf_val.page_count,
                page_count_method="pypdf",
                page_count_verified=True,
                tool_name="typst",
                tool_version=final_pdf_ver,
                font_family_used=final_pdf_font,
                warnings=list(final_pdf_val.warnings),
            )
        )
    if RenderFormat.DOCX in formats and final_docx_bytes is not None and final_docx_val is not None:
        docx_name = f"{prefix}.docx"
        _atomic_write_bytes(output_dir / docx_name, final_docx_bytes)
        method_lit: Literal["libreoffice_pdf", "unverified"] = (
            "libreoffice_pdf" if final_docx_method == "libreoffice_pdf" else "unverified"
        )
        artifacts.append(
            RenderArtifactReport(
                format=RenderFormat.DOCX,
                filename=docx_name,
                sha256=_sha256_bytes(final_docx_bytes),
                byte_size=len(final_docx_bytes),
                page_count=final_docx_pages,
                page_count_method=method_lit,
                page_count_verified=final_docx_verified,
                tool_name="python-docx",
                tool_version=final_docx_ver,
                font_family_used=final_docx_font,
                warnings=list(final_docx_val.warnings),
            )
        )

    final_view = strip_to_renderer_safe(working_doc)
    return CVRenderResult(
        status="rendered",
        audience=generation_request.audience,
        destination=reverified.destination,
        template_id=template.template_id,
        template_version=template.template_version,
        template_digest=template_digest,
        template_config_digest=template.template_digest(),
        source_semantic_digest=source_doc.semantic_digest,
        final_semantic_digest=working_doc.semantic_digest,
        final_content_digest=final_view.content_digest,
        final_projection_digest=final_view.compute_projection_digest(),
        final_document=working_doc,
        pagination_attempts=attempts,
        trimmed_items=trim_log,
        artifacts=artifacts,
        validation_reports=val_reports,
        parity_ok=parity_ok,
        warnings=sorted(set(warnings)),
        blockers=[],
        rendered_at=eff_now,
    )


def run_synthetic_cv_render_demo(output_dir: Path) -> dict[str, object]:
    """Run synthetic zero-network public CV PDF + DOCX rendering demo."""
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    cv_res = generate_cv_candidate(snap, req)
    render_res = render_cv_documents(
        snap,
        req,
        cv_res,
        output_dir=output_dir,
        rendered_at=ts,
    )
    return {
        "synthetic": True,
        "status": render_res.status,
        "audience": render_res.audience.value,
        "template_id": render_res.template_id,
        "template_version": render_res.template_version,
        "pagination_attempts": render_res.pagination_attempts,
        "parity_ok": render_res.parity_ok,
        "artifacts": [
            {
                "format": a.format.value,
                "filename": a.filename,
                "sha256": a.sha256,
                "byte_size": a.byte_size,
                "page_count": a.page_count,
                "page_count_verified": a.page_count_verified,
            }
            for a in render_res.artifacts
        ],
        "blockers": render_res.blockers,
    }
