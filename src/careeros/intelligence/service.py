"""High-level evidence-grounded intelligence orchestrator (`MOD-04`)."""

from __future__ import annotations

import time
from collections.abc import Callable

from pydantic import ValidationError

from careeros.errors import InferenceError
from careeros.intelligence.cache import InMemoryInferenceCache, compute_inference_fingerprint
from careeros.intelligence.disclosure import AIDisclosurePolicy, build_disclosable_inference_request
from careeros.intelligence.fallback import DeterministicFallbackProvider
from careeros.intelligence.grounding import validate_grounded_response
from careeros.intelligence.models import (
    GroundedInferenceResult,
    InferenceBudget,
    IntelligenceProvider,
    IntelligenceTaskType,
    PermittedCareerPreferences,
    ProviderKind,
)
from careeros.intelligence.prompts import render_inference_prompt
from careeros.knowledge.enums import PublicationDestination
from careeros.knowledge.snapshot import KnowledgeSnapshot


def run_grounded_intelligence(
    snapshot: KnowledgeSnapshot,
    *,
    task_type: IntelligenceTaskType,
    destination: PublicationDestination = PublicationDestination.PUBLIC_PORTFOLIO,
    preferences: PermittedCareerPreferences | None = None,
    budget: InferenceBudget | None = None,
    disclosure_policy: AIDisclosurePolicy | None = None,
    primary_provider: IntelligenceProvider | None = None,
    fallback_provider: DeterministicFallbackProvider | None = None,
    cache: InMemoryInferenceCache | None = None,
    primary_provider_kind: ProviderKind = ProviderKind.DETERMINISTIC,
    primary_model_id: str = DeterministicFallbackProvider.MODEL_ID,
    policy_version: str = "2026.12.20",
    clock: Callable[[], float] = time.monotonic,
) -> GroundedInferenceResult:
    """Execute allowlisted, cached, fallback-resilient, evidence-grounded intelligence."""
    request = build_disclosable_inference_request(
        snapshot,
        task_type=task_type,
        destination=destination,
        preferences=preferences,
        budget=budget,
        policy=disclosure_policy,
    )
    rendered_prompt = render_inference_prompt(request)
    fingerprint = compute_inference_fingerprint(
        request,
        provider=primary_provider_kind,
        model=primary_model_id,
        policy_version=policy_version,
    )

    if cache is not None:
        cached = cache.get_validated(fingerprint, request=request, snapshot=snapshot)
        if cached is not None:
            return cached

    active_fallback = fallback_provider or DeterministicFallbackProvider()
    active_primary: IntelligenceProvider = primary_provider or active_fallback
    deadline = clock() + request.budget.overall_deadline_seconds
    used_fallback = False
    warnings: list[str] = []

    try:
        raw_response = active_primary.generate(
            request,
            rendered_prompt=rendered_prompt,
            deadline_monotonic=deadline,
        )
    except (InferenceError, ValidationError) as exc:
        if isinstance(active_primary, DeterministicFallbackProvider):
            raise
        code = exc.code if isinstance(exc, InferenceError) else "INVALID_PROVIDER_PAYLOAD"
        used_fallback = True
        warnings.append(f"Primary provider unavailable ({code}); used deterministic fallback.")
        raw_response = active_fallback.generate(
            request,
            rendered_prompt=rendered_prompt,
            deadline_monotonic=deadline,
        )

    if used_fallback:
        updated_meta = raw_response.metadata.model_copy(
            update={"used_fallback": True, "sanitised_warnings": warnings}
        )
        raw_response = raw_response.model_copy(
            update={"metadata": updated_meta, "warnings": [*raw_response.warnings, *warnings]}
        )

    try:
        grounded = validate_grounded_response(
            raw_response,
            request=request,
            snapshot=snapshot,
            fingerprint=fingerprint,
        )
    except ValueError as exc:
        raise InferenceError(
            "Provider output failed grounding contract validation.",
            code="GROUNDING_CONTRACT_ERROR",
        ) from exc

    if cache is not None and not grounded.rejected_claims:
        cache.put(fingerprint, raw_response)
    return grounded
