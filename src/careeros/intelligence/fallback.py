"""Zero-network deterministic template fallback engine (`T-502`, `F-056`, `F-057`)."""

from __future__ import annotations

from typing import Literal

from careeros.intelligence.models import (
    CandidateAssertion,
    InferenceProviderMetadata,
    InferenceRequest,
    InferenceResponse,
    IntelligenceTaskType,
    ProviderKind,
    RenderedPrompt,
)
from careeros.knowledge.enums import ContributionScope


class DeterministicFallbackProvider:
    """Permanent zero-cost deterministic provider requiring no API keys or network."""

    MODEL_ID = "deterministic-template-v1"

    def generate(
        self,
        request: InferenceRequest,
        *,
        rendered_prompt: RenderedPrompt,
        deadline_monotonic: float,
    ) -> InferenceResponse:
        """Generate reproducible template assertions strictly from approved evidence."""
        del rendered_prompt, deadline_monotonic
        candidates: list[CandidateAssertion] = []
        missing_info: list[str] = []

        if request.task_type == IntelligenceTaskType.CERTIFICATION_SUMMARY:
            ordered_certs = sorted(request.approved_certifications, key=lambda c: c.cert_id)
            for cert in ordered_certs:
                if not cert.evidence_ids:
                    missing_info.append(
                        f"No eligible evidence_ids available for certification '{cert.cert_id}'."
                    )
                    continue
                expiry_clause = (
                    f", expires {cert.expiry_date.isoformat()}"
                    if cert.expiry_date is not None
                    else ""
                )
                text = (
                    f"Certification '{cert.title}' issued by {cert.issuer} on "
                    f"{cert.issue_date.isoformat()}{expiry_clause}."
                )
                candidates.append(
                    CandidateAssertion(
                        assertion_id=f"det_cert_{cert.cert_id}",
                        kind="certification_summary",
                        subject_id=cert.cert_id,
                        fact_type="certification_summary",
                        factual_value=cert.title[:200],
                        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                        text=text[:500],
                        evidence_ids=list(cert.evidence_ids),
                    )
                )
            if not ordered_certs:
                missing_info.append(
                    "No publicly approved and AI-disclosable certifications available."
                )
            return InferenceResponse(
                candidates=candidates,
                missing_information=missing_info,
                warnings=[],
                metadata=InferenceProviderMetadata(
                    provider=ProviderKind.DETERMINISTIC,
                    model=self.MODEL_ID,
                    prompt_version=request.prompt_version,
                    output_schema_version=request.output_schema_version,
                    requests_used=0,
                    used_fallback=False,
                    cache_hit=False,
                ),
            )

        ordered_projects = sorted(request.approved_projects, key=lambda p: p.project_id)
        for proj in ordered_projects:
            if not proj.evidence_ids:
                missing_info.append(
                    f"No eligible evidence_ids available for project '{proj.project_id}'."
                )
                continue

            tech_str = ", ".join(proj.technologies) if proj.technologies else "documented stack"
            is_individual = proj.contribution_scope == ContributionScope.INDIVIDUAL_CONTRIBUTION
            if request.task_type == IntelligenceTaskType.PROJECT_ANALYSIS:
                summary = (
                    proj.summary
                    or f"Project '{proj.title}' documented with {tech_str}."
                )
                candidates.append(
                    CandidateAssertion(
                        assertion_id=f"det_sum_{proj.project_id}",
                        kind="project_summary",
                        subject_id=proj.project_id,
                        fact_type="project_summary",
                        factual_value=proj.title[:200],
                        contribution_scope=proj.contribution_scope,
                        text=summary[:500],
                        evidence_ids=list(proj.evidence_ids),
                        technologies=list(proj.technologies),
                        target_project_id=proj.project_id,
                    )
                )
            else:
                fact_type_val: Literal["personal_contribution", "technology_usage"]
                if is_individual:
                    bullet = f"Implemented {proj.title} using {tech_str}."
                    fact_type_val = "personal_contribution"
                else:
                    bullet = f"Project '{proj.title}' uses {tech_str}."
                    fact_type_val = "technology_usage"
                candidates.append(
                    CandidateAssertion(
                        assertion_id=f"det_bul_{proj.project_id}",
                        kind="career_bullet",
                        subject_id=proj.project_id,
                        fact_type=fact_type_val,
                        factual_value=proj.title[:200],
                        contribution_scope=proj.contribution_scope,
                        text=bullet[:500],
                        evidence_ids=list(proj.evidence_ids),
                        technologies=list(proj.technologies),
                        target_project_id=proj.project_id,
                    )
                )
                missing_info.append(
                    f"Impact metrics not present in approved evidence for '{proj.project_id}'."
                )

        if not ordered_projects:
            missing_info.append("No publicly approved and AI-disclosable projects available.")

        return InferenceResponse(
            candidates=candidates,
            missing_information=missing_info,
            warnings=[],
            metadata=InferenceProviderMetadata(
                provider=ProviderKind.DETERMINISTIC,
                model=self.MODEL_ID,
                prompt_version=request.prompt_version,
                output_schema_version=request.output_schema_version,
                requests_used=0,
                used_fallback=False,
                cache_hit=False,
            ),
        )
