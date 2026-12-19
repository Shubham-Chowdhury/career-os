"""Evidence-grounded validation of provider candidate assertions (`MOD-04`)."""

from __future__ import annotations

import re

from careeros.errors import PrivacyViolationError
from careeros.intelligence.disclosure import assert_no_sensitive_content
from careeros.intelligence.models import (
    ApprovedEvidenceFact,
    ApprovedProjectContext,
    CandidateAssertion,
    GroundedInferenceResult,
    InferenceRequest,
    InferenceResponse,
    ValidatedCandidateAssertion,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.knowledge.enums import PrivacyClassification, VerificationState
from careeros.knowledge.snapshot import KnowledgeSnapshot

_DISALLOWED_STATES = frozenset({VerificationState.DISPUTED, VerificationState.REVOKED})
_METRIC_PATTERN = re.compile(
    r"(?:\$\d[\d,.]*|\b\d+(?:\.\d+)?%|\b\d+(?:\.\d+)?[kKmMbB]?\+?\s+"
    r"(?:users|customers|clients|requests|rps|ms|x\s+faster|revenue|downloads)\b)",
    re.I,
)


def _eligible_evidence_index(
    request: InferenceRequest,
    snapshot: KnowledgeSnapshot,
) -> dict[str, ApprovedEvidenceFact]:
    snap_ev = {ev.id: ev for ev in snapshot.evidence}
    eligible: dict[str, ApprovedEvidenceFact] = {}
    for req_ev in request.approved_evidence:
        raw_ev = snap_ev.get(req_ev.evidence_id)
        if (
            raw_ev is None
            or not raw_ev.is_current
            or raw_ev.verification_state in _DISALLOWED_STATES
            or raw_ev.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or raw_ev.source_digest != req_ev.source_digest
        ):
            continue
        eligible[req_ev.evidence_id] = req_ev
    return eligible


def _supported_metric_corpus(
    cited_facts: list[ApprovedEvidenceFact],
    project_ctx: ApprovedProjectContext | None,
) -> str:
    parts: list[str] = []
    for fact in cited_facts:
        parts.extend(fact.sanitised_facts.values())
    if project_ctx is not None and project_ctx.summary:
        parts.append(project_ctx.summary)
    return " ".join(parts).casefold()


def validate_grounded_response(
    response: InferenceResponse,
    *,
    request: InferenceRequest,
    snapshot: KnowledgeSnapshot,
    fingerprint: Sha256Digest,
) -> GroundedInferenceResult:
    """Validate every candidate assertion against eligible structured evidence."""
    if response.metadata.prompt_version != request.prompt_version:
        raise ValueError("Provider response prompt_version does not match request.")
    if response.metadata.output_schema_version != request.output_schema_version:
        raise ValueError("Provider response output_schema_version does not match request.")

    eligible_ev = _eligible_evidence_index(request, snapshot)
    projects_by_id = {p.project_id: p for p in request.approved_projects}

    validated: list[CandidateAssertion] = []
    rejected: list[ValidatedCandidateAssertion] = []

    for candidate in response.candidates:
        reasons: list[str] = []

        try:
            assert_no_sensitive_content(candidate.text, field_label="candidate.text")
        except PrivacyViolationError:
            reasons.append("Candidate text contains disallowed sensitive content.")

        if not candidate.evidence_ids:
            reasons.append("Candidate lacks supporting evidence_ids.")
        else:
            missing_ev = [eid for eid in candidate.evidence_ids if eid not in eligible_ev]
            if missing_ev:
                reasons.append("Candidate cites ineligible, stale, or unknown evidence_ids.")

        proj_ctx: ApprovedProjectContext | None = None
        if candidate.target_project_id is not None:
            proj_ctx = projects_by_id.get(candidate.target_project_id)
            if proj_ctx is None:
                reasons.append("Candidate targets unapproved or unknown project_id.")
            elif candidate.evidence_ids and not set(candidate.evidence_ids).intersection(
                proj_ctx.evidence_ids
            ):
                reasons.append("Candidate evidence_ids do not belong to target project.")

        cited_facts = [eligible_ev[eid] for eid in candidate.evidence_ids if eid in eligible_ev]
        supported_techs = {t.casefold() for f in cited_facts for t in f.technologies}
        if proj_ctx is not None:
            supported_techs.update(t.casefold() for t in proj_ctx.technologies)

        bad_techs = [t for t in candidate.technologies if t.casefold() not in supported_techs]
        if bad_techs:
            reasons.append("Candidate claims unsupported technologies not present in evidence.")

        corpus = _supported_metric_corpus(cited_facts, proj_ctx)
        for metric_match in _METRIC_PATTERN.findall(candidate.text):
            if metric_match.casefold() not in corpus:
                reasons.append("Candidate contains ungrounded numeric or impact metric.")
                break

        if reasons:
            rejected.append(
                ValidatedCandidateAssertion(
                    assertion=candidate,
                    validation_status="rejected_unsupported",
                    rejection_reasons=reasons,
                )
            )
        else:
            validated.append(candidate)

    return GroundedInferenceResult(
        validated_claims=validated,
        rejected_claims=rejected,
        missing_information=list(response.missing_information),
        warnings=list(response.warnings),
        metadata=response.metadata,
        fingerprint=fingerprint,
    )
