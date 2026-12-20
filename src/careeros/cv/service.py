"""High-level CV content generation service (`MOD-06A`)."""

from __future__ import annotations

from pydantic import ValidationError

from careeros.cv.budget import apply_content_budget
from careeros.cv.composition import compose_cv_sections
from careeros.cv.eligibility import (
    extract_contact_header,
    index_approvals_by_target,
    resolve_destination,
)
from careeros.cv.models import (
    ContactDisclosurePolicy,
    ContactHeader,
    CVAudience,
    CVContentDocument,
    CVGenerationRequest,
    CVGenerationResult,
    CVValidationReport,
)
from careeros.cv.tailoring import apply_role_tailoring
from careeros.cv.validation import strip_to_renderer_safe, validate_cv_document
from careeros.intelligence.models import GroundedInferenceResult
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.models import RankingResult


def generate_cv_candidate(
    snapshot: KnowledgeSnapshot,
    request: CVGenerationRequest,
    *,
    owner_contact_policy: ContactDisclosurePolicy | None = None,
    ranking_result: RankingResult | None = None,
    grounded_results: list[GroundedInferenceResult] | None = None,
) -> CVGenerationResult:
    """Compose, tailor, budget, and validate a privacy-safe CV candidate."""
    destination = resolve_destination(request.audience)
    try:
        validated_snapshot = KnowledgeSnapshot.model_validate(snapshot.model_dump(mode="python"))
    except (ValidationError, Exception):
        return CVGenerationResult(
            status="blocked",
            audience=request.audience,
            destination=destination,
            validation=CVValidationReport(valid=False, errors=["invalid_knowledge_snapshot"]),
            blockers=["invalid_knowledge_snapshot"],
        )

    snap_digest = validated_snapshot.compute_digest()
    if ranking_result is not None:
        if ranking_result.snapshot_digest != snap_digest:
            return CVGenerationResult(
                status="blocked",
                audience=request.audience,
                destination=destination,
                validation=CVValidationReport(valid=False, errors=["stale_ranking_decision"]),
                blockers=["stale_ranking_decision"],
            )
        if ranking_result.conflict_blocked:
            return CVGenerationResult(
                status="blocked",
                audience=request.audience,
                destination=destination,
                validation=CVValidationReport(valid=False, errors=["ranking_conflict_blocked"]),
                blockers=["ranking_conflict_blocked"],
            )

    approvals = index_approvals_by_target(validated_snapshot.approvals)
    contact = (
        extract_contact_header(
            validated_snapshot.profiles[0],
            audience=request.audience,
            contact_policy=request.contact_policy,
            approvals_by_target=approvals,
            owner_contact_policy=owner_contact_policy,
        )
        if validated_snapshot.profiles
        else ContactHeader(full_name="Authorized Profile Unavailable")
    )
    sections, excluded_reasons, comp_blockers = compose_cv_sections(
        validated_snapshot,
        request,
        ranking_result=ranking_result,
        grounded_results=grounded_results,
    )
    if comp_blockers:
        return CVGenerationResult(
            status="blocked",
            audience=request.audience,
            destination=destination,
            validation=CVValidationReport(valid=False, errors=comp_blockers),
            blockers=comp_blockers,
        )

    tailored_sections, missing_gaps, coverage_heur = apply_role_tailoring(
        sections, request.target_role
    )
    budgeted_sections, trimmed_items, budget_blockers = apply_content_budget(
        tailored_sections, request.budget
    )
    if budget_blockers:
        return CVGenerationResult(
            status="blocked",
            audience=request.audience,
            destination=destination,
            validation=CVValidationReport(valid=False, errors=budget_blockers),
            blockers=budget_blockers,
        )

    draft = CVContentDocument(
        audience=request.audience,
        destination=destination,
        snapshot_digest=snap_digest,
        ranking_policy_digest=ranking_result.policy_digest if ranking_result else None,
        template=request.template,
        contact=contact,
        sections=budgeted_sections,
        missing_skill_gaps=missing_gaps,
        keyword_coverage_heuristic=coverage_heur,
        trimmed_items=trimmed_items,
        quarantined_or_excluded_reasons=excluded_reasons,
        semantic_digest=f"sha256:{'0' * 64}",
        generated_at=request.generated_at,
    )
    signed = draft.model_copy(update={"semantic_digest": draft.compute_semantic_digest()})
    report = validate_cv_document(
        signed,
        expected_snapshot_digest=snap_digest,
        budget=request.budget,
        ranking_result=ranking_result,
        locked_bullet_digests=request.locked_bullet_digests,
    )
    if not report.valid:
        return CVGenerationResult(
            status="blocked",
            audience=request.audience,
            destination=destination,
            validation=report,
            blockers=list(report.errors),
        )

    return CVGenerationResult(
        status="ready",
        audience=request.audience,
        destination=destination,
        document=signed,
        renderer_safe_document=strip_to_renderer_safe(signed),
        validation=report,
        blockers=[],
        semantic_digest=signed.semantic_digest,
    )


def generate_dual_cv_candidates(
    snapshot: KnowledgeSnapshot,
    *,
    public_request: CVGenerationRequest,
    private_request: CVGenerationRequest,
    owner_public_contact_policy: ContactDisclosurePolicy | None = None,
    owner_private_contact_policy: ContactDisclosurePolicy | None = None,
    ranking_result: RankingResult | None = None,
    grounded_results: list[GroundedInferenceResult] | None = None,
) -> dict[str, CVGenerationResult]:
    """Generate separate public and private CV candidate results without publishing."""
    if public_request.audience != CVAudience.PUBLIC:
        raise ValueError("public_request must target CVAudience.PUBLIC.")
    if private_request.audience == CVAudience.PUBLIC:
        raise ValueError("private_request must target PRIVATE or TAILORED_PRIVATE.")
    return {
        "public": generate_cv_candidate(
            snapshot,
            public_request,
            owner_contact_policy=owner_public_contact_policy,
            ranking_result=ranking_result,
            grounded_results=grounded_results,
        ),
        "private": generate_cv_candidate(
            snapshot,
            private_request,
            owner_contact_policy=owner_private_contact_policy,
            ranking_result=ranking_result,
            grounded_results=grounded_results,
        ),
    }
