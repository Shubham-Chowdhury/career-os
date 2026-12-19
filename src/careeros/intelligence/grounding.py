"""Conservative structured evidence-grounded validation (`F-050`, `F-056`, `F-057`)."""

from __future__ import annotations

import re

from careeros.intelligence.disclosure import has_sensitive_content
from careeros.intelligence.models import (
    ApprovedCertificationContext,
    ApprovedEvidenceFact,
    ApprovedProjectContext,
    CandidateAssertion,
    GroundedInferenceResult,
    InferenceRequest,
    InferenceResponse,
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
_METRIC_PATTERN = re.compile(
    r"(?:\$\d[\d,.]*|\b\d+(?:\.\d+)?%|\b\d+(?:\.\d+)?[kKmMbB]?\+?\s+"
    r"(?:users|customers|clients|requests|rps|ms|x\s+faster|revenue|downloads)\b)",
    re.I,
)
_UNGROUNDED_QUALITATIVE_PATTERN = re.compile(
    r"\b(?:led\s+a\s+|global\s+engineering\s+team|multinational|award-winning|"
    r"thousands\s+of\s+clients|enterprise\s+platform|reduced\s+latency\s+by|"
    r"forty\s+percent|industry-leading)\b",
    re.I,
)
_PERSONAL_CONTRIBUTION_VERBS = re.compile(
    r"^(?:built|led|owned|architected|designed|implemented|spearheaded)\b",
    re.I,
)
_KNOWN_TECH_KEYWORDS = (
    "kubernetes",
    "docker",
    "terraform",
    "graphql",
    "react",
    "pytorch",
    "tensorflow",
    "spark",
    "kafka",
    "rust",
    "golang",
    "java",
    "python",
    "typescript",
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
            or raw_ev.archived
            or not raw_ev.ai_disclosure_allowed
            or raw_ev.verification_state in _DISALLOWED_STATES
            or raw_ev.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or raw_ev.source_digest != req_ev.source_digest
        ):
            continue
        eligible[req_ev.evidence_id] = req_ev
    return eligible


def _supported_fact_corpus(
    cited_facts: list[ApprovedEvidenceFact],
    project_ctx: ApprovedProjectContext | None,
    cert_ctx: ApprovedCertificationContext | None,
) -> str:
    parts: list[str] = []
    for fact in cited_facts:
        parts.extend(fact.sanitised_facts.values())
    if project_ctx is not None and project_ctx.summary:
        parts.append(project_ctx.summary)
    if cert_ctx is not None:
        parts.extend([cert_ctx.title, cert_ctx.issuer, cert_ctx.issue_date.isoformat()])
    return " ".join(parts).casefold()


def _scrub_list(items: list[str]) -> list[str]:
    clean: list[str] = []
    for item in items:
        if has_sensitive_content(item) is None:
            clean.append(item[:200])
    return clean


def validate_grounded_response(
    response: InferenceResponse,
    *,
    request: InferenceRequest,
    snapshot: KnowledgeSnapshot,
    fingerprint: Sha256Digest,
) -> GroundedInferenceResult:
    """Validate every structured candidate assertion against eligible snapshot evidence."""
    if response.metadata.prompt_version != request.prompt_version:
        raise ValueError("Provider response prompt_version does not match request.")
    if response.metadata.output_schema_version != request.output_schema_version:
        raise ValueError("Provider response output_schema_version does not match request.")

    eligible_ev = _eligible_evidence_index(request, snapshot)
    projects_by_id = {p.project_id: p for p in request.approved_projects}
    certs_by_id = {c.cert_id: c for c in request.approved_certifications}

    validated: list[CandidateAssertion] = []
    rejected: list[ValidatedCandidateAssertion] = []

    for candidate in response.candidates:
        reasons: list[str] = []
        had_sensitive = False

        if has_sensitive_content(candidate.text) is not None or (
            candidate.factual_value is not None
            and has_sensitive_content(candidate.factual_value) is not None
        ):
            had_sensitive = True
            reasons.append("Candidate text contains disallowed sensitive content.")

        if not candidate.evidence_ids:
            reasons.append("Candidate lacks supporting evidence_ids.")
        else:
            missing_ev = [eid for eid in candidate.evidence_ids if eid not in eligible_ev]
            if missing_ev:
                reasons.append("Candidate cites ineligible, stale, or unverified evidence_ids.")

        proj_ctx: ApprovedProjectContext | None = None
        cert_ctx: ApprovedCertificationContext | None = None
        if (
            candidate.fact_type == "certification_summary"
            or candidate.kind == "certification_summary"
        ):
            cert_id = candidate.subject_id
            cert_ctx = certs_by_id.get(cert_id) if cert_id else None
            if cert_ctx is None:
                reasons.append("Certification summary targets unapproved or unknown certification.")
            elif candidate.evidence_ids and not set(candidate.evidence_ids).intersection(
                cert_ctx.evidence_ids
            ):
                reasons.append("Certification summary cites unrelated evidence_ids.")
        elif candidate.target_project_id is not None:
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

        text_low = candidate.text.casefold()
        for tech_kw in _KNOWN_TECH_KEYWORDS:
            if re.search(rf"\b{re.escape(tech_kw)}\b", text_low) and tech_kw not in supported_techs:
                reasons.append("Candidate free text mentions technology absent from evidence.")
                break

        corpus = _supported_fact_corpus(cited_facts, proj_ctx, cert_ctx)
        for metric_match in _METRIC_PATTERN.findall(candidate.text):
            if metric_match.casefold() not in corpus:
                reasons.append("Candidate contains ungrounded numeric or impact metric.")
                break

        qual_match = _UNGROUNDED_QUALITATIVE_PATTERN.search(candidate.text)
        if qual_match and qual_match.group(0).casefold() not in corpus:
            reasons.append("Candidate contains ungrounded qualitative accomplishment.")

        if _PERSONAL_CONTRIBUTION_VERBS.match(candidate.text.strip()) or (
            candidate.fact_type == "personal_contribution"
        ):
            if not cited_facts or any(
                f.contribution_scope != ContributionScope.INDIVIDUAL_CONTRIBUTION
                for f in cited_facts
            ):
                reasons.append(
                    "Personal contribution wording requires INDIVIDUAL_CONTRIBUTION evidence."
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
                    rejection_reasons=reasons,
                )
            )
        else:
            validated.append(candidate)

    return GroundedInferenceResult(
        validated_claims=validated,
        rejected_claims=rejected,
        missing_information=_scrub_list(response.missing_information),
        warnings=_scrub_list(response.warnings),
        metadata=response.metadata,
        fingerprint=fingerprint,
    )
