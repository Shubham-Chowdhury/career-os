"""Conservative authoritative fact registry and controlled rendering (`FIX-003`)."""

from __future__ import annotations

from dataclasses import dataclass

from careeros.intelligence.disclosure import has_sensitive_content
from careeros.intelligence.models import (
    ApprovedEvidenceFact,
    CandidateAssertion,
    GroundedInferenceResult,
    InferenceRequest,
    InferenceResponse,
    IntelligenceTaskType,
    ValidatedCandidateAssertion,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.knowledge.enums import ContributionScope, PrivacyClassification, VerificationState
from careeros.knowledge.snapshot import KnowledgeSnapshot

_DISALLOWED_STATES = frozenset(
    {
        VerificationState.DISPUTED,
        VerificationState.REVOKED,
        VerificationState.UNKNOWN,
        VerificationState.EXTRACTED,
        VerificationState.INFERRED,
    }
)


@dataclass(frozen=True, slots=True)
class AuthoritativeFact:
    """Single trusted fact derived from current verified snapshot records."""

    subject_id: str
    fact_type: str
    factual_value: str
    rendered_text: str
    evidence_ids: frozenset[str]
    contribution_scope: ContributionScope
    technologies: frozenset[str]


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
            or raw_ev.archived
            or not raw_ev.ai_disclosure_allowed
            or raw_ev.verification_state in _DISALLOWED_STATES
            or raw_ev.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or raw_ev.source_digest != req_ev.source_digest
        ):
            continue
        eligible[req_ev.evidence_id] = req_ev
    return eligible


def build_authoritative_fact_registry(
    request: InferenceRequest,
    eligible_ev: dict[str, ApprovedEvidenceFact],
) -> list[AuthoritativeFact]:
    """Build bounded registry of trusted facts and their deterministic controlled renderings."""
    facts: list[AuthoritativeFact] = []

    if request.task_type == IntelligenceTaskType.CERTIFICATION_SUMMARY:
        for cert in request.approved_certifications:
            ev_set = frozenset(eid for eid in cert.evidence_ids if eid in eligible_ev)
            if not ev_set:
                continue
            expiry_clause = (
                f", expires {cert.expiry_date.isoformat()}" if cert.expiry_date is not None else ""
            )
            rendered = (
                f"Certification '{cert.title}' issued by {cert.issuer} on "
                f"{cert.issue_date.isoformat()}{expiry_clause}."
            )[:500]
            facts.append(
                AuthoritativeFact(
                    subject_id=cert.cert_id,
                    fact_type="certification_summary",
                    factual_value=cert.title[:200],
                    rendered_text=rendered,
                    evidence_ids=ev_set,
                    contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                    technologies=frozenset(),
                )
            )
        return facts

    for proj in request.approved_projects:
        ev_set = frozenset(eid for eid in proj.evidence_ids if eid in eligible_ev)
        if not ev_set:
            continue
        tech_set = frozenset(t.casefold() for t in proj.technologies)
        tech_str = ", ".join(proj.technologies) if proj.technologies else "documented stack"

        if request.task_type == IntelligenceTaskType.PROJECT_ANALYSIS:
            rendered = (proj.summary or f"Project '{proj.title}' documented with {tech_str}.")[:500]
            facts.append(
                AuthoritativeFact(
                    subject_id=proj.project_id,
                    fact_type="project_summary",
                    factual_value=proj.title[:200],
                    rendered_text=rendered,
                    evidence_ids=ev_set,
                    contribution_scope=proj.contribution_scope,
                    technologies=tech_set,
                )
            )
        else:
            is_ind = all(
                eligible_ev[eid].contribution_scope == ContributionScope.INDIVIDUAL_CONTRIBUTION
                for eid in ev_set
            )
            if is_ind:
                rendered = f"Implemented {proj.title} using {tech_str}."[:500]
                facts.append(
                    AuthoritativeFact(
                        subject_id=proj.project_id,
                        fact_type="personal_contribution",
                        factual_value=proj.title[:200],
                        rendered_text=rendered,
                        evidence_ids=ev_set,
                        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                        technologies=tech_set,
                    )
                )
            else:
                rendered = f"Project '{proj.title}' uses {tech_str}."[:500]
                facts.append(
                    AuthoritativeFact(
                        subject_id=proj.project_id,
                        fact_type="technology_usage",
                        factual_value=proj.title[:200],
                        rendered_text=rendered,
                        evidence_ids=ev_set,
                        contribution_scope=proj.contribution_scope,
                        technologies=tech_set,
                    )
                )
    return facts


def _scrub_list(items: list[str]) -> list[str]:
    return [item[:200] for item in items if has_sensitive_content(item) is None]


def validate_grounded_response(
    response: InferenceResponse,
    *,
    request: InferenceRequest,
    snapshot: KnowledgeSnapshot,
    fingerprint: Sha256Digest,
) -> GroundedInferenceResult:
    """Validate candidates strictly against authoritative facts & controlled renderings."""
    if response.metadata.prompt_version != request.prompt_version:
        raise ValueError("Provider response prompt_version does not match request.")
    if response.metadata.output_schema_version != request.output_schema_version:
        raise ValueError("Provider response output_schema_version does not match request.")

    eligible_ev = _eligible_evidence_index(request, snapshot)
    registry = build_authoritative_fact_registry(request, eligible_ev)

    validated: list[CandidateAssertion] = []
    rejected: list[ValidatedCandidateAssertion] = []

    for candidate in response.candidates:
        reasons: list[str] = []
        had_sensitive = (
            has_sensitive_content(candidate.text) is not None
            or (
                candidate.factual_value is not None
                and has_sensitive_content(candidate.factual_value) is not None
            )
        )
        if had_sensitive:
            reasons.append("Candidate contains disallowed sensitive content.")

        if not candidate.evidence_ids:
            reasons.append("Candidate lacks supporting evidence_ids.")
        else:
            if any(eid not in eligible_ev for eid in candidate.evidence_ids):
                reasons.append("Candidate cites ineligible, stale, or unverified evidence_ids.")

        if (
            candidate.target_project_id is not None
            and candidate.subject_id is not None
            and candidate.target_project_id != candidate.subject_id
        ):
            reasons.append("Candidate subject_id and target_project_id disagree.")

        subj_id = candidate.subject_id or candidate.target_project_id
        matched_fact: AuthoritativeFact | None = None
        if not reasons:
            for fact in registry:
                if (
                    fact.subject_id == subj_id
                    and fact.fact_type == candidate.fact_type
                    and set(candidate.evidence_ids).issubset(fact.evidence_ids)
                    and (
                        candidate.factual_value is None
                        or candidate.factual_value == fact.factual_value
                    )
                    and candidate.contribution_scope == fact.contribution_scope
                    and all(t.casefold() in fact.technologies for t in candidate.technologies)
                    and candidate.text == fact.rendered_text
                ):
                    matched_fact = fact
                    break

            if matched_fact is None:
                reasons.append(
                    "Candidate does not match an authoritative fact and controlled rendering."
                )

        if reasons:
            sanitised_cand = (
                candidate.model_copy(
                    update={"text": "[REDACTED_SENSITIVE_CANDIDATE]", "factual_value": None}
                )
                if had_sensitive
                else candidate
            )
            rejected.append(
                ValidatedCandidateAssertion(
                    assertion=sanitised_cand,
                    validation_status="rejected_unsupported",
                    rejection_reasons=_scrub_list(reasons),
                )
            )
        else:
            validated.append(candidate)

    sanitised_meta = response.metadata.model_copy(
        update={"sanitised_warnings": _scrub_list(response.metadata.sanitised_warnings)}
    )
    return GroundedInferenceResult(
        validated_claims=validated,
        rejected_claims=rejected,
        missing_information=_scrub_list(response.missing_information),
        warnings=_scrub_list(response.warnings),
        metadata=sanitised_meta,
        fingerprint=fingerprint,
    )
