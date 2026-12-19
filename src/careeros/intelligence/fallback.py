"""Zero-network deterministic template fallback engine (`T-502`)."""

from __future__ import annotations

from careeros.intelligence.models import (
    CandidateAssertion,
    InferenceProviderMetadata,
    InferenceRequest,
    InferenceResponse,
    IntelligenceTaskType,
    ProviderKind,
    RenderedPrompt,
)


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

        ordered_projects = sorted(request.approved_projects, key=lambda p: p.project_id)
        for proj in ordered_projects:
            if not proj.evidence_ids:
                missing_info.append(
                    f"No eligible evidence_ids available for project '{proj.project_id}'."
                )
                continue

            tech_str = ", ".join(proj.technologies) if proj.technologies else "documented stack"
            if request.task_type == IntelligenceTaskType.PROJECT_ANALYSIS:
                summary = proj.summary or f"Verified project '{proj.title}' using {tech_str}."
                candidates.append(
                    CandidateAssertion(
                        assertion_id=f"det_sum_{proj.project_id}",
                        kind="project_summary",
                        text=summary[:500],
                        evidence_ids=list(proj.evidence_ids),
                        technologies=list(proj.technologies),
                        target_project_id=proj.project_id,
                    )
                )
            elif request.task_type == IntelligenceTaskType.CAREER_BULLET_GENERATION:
                bullet = f"Built {proj.title} using {tech_str}."
                if proj.summary:
                    bullet = f"Built {proj.title} ({proj.summary}) using {tech_str}."
                candidates.append(
                    CandidateAssertion(
                        assertion_id=f"det_bul_{proj.project_id}",
                        kind="career_bullet",
                        text=bullet[:500],
                        evidence_ids=list(proj.evidence_ids),
                        technologies=list(proj.technologies),
                        target_project_id=proj.project_id,
                    )
                )
                missing_info.append(
                    f"Impact metrics not present in approved evidence for '{proj.project_id}'."
                )
            else:
                candidates.append(
                    CandidateAssertion(
                        assertion_id=f"det_clm_{proj.project_id}",
                        kind="claim",
                        text=f"Documented {proj.title} implemented with {tech_str}."[:500],
                        evidence_ids=list(proj.evidence_ids),
                        technologies=list(proj.technologies),
                        target_project_id=proj.project_id,
                    )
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
