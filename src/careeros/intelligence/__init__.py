"""Evidence-grounded AI intelligence and deterministic fallback (`MOD-04`)."""

from careeros.intelligence.cache import InMemoryInferenceCache, compute_inference_fingerprint
from careeros.intelligence.disclosure import (
    AIDisclosurePolicy,
    assert_no_sensitive_content,
    build_disclosable_inference_request,
)
from careeros.intelligence.evaluation import (
    AIEvaluationHarnessResult,
    EvaluationPillarResult,
    run_cp5_ai_evaluation_harness,
)
from careeros.intelligence.fallback import DeterministicFallbackProvider
from careeros.intelligence.gemini import (
    VERIFIED_FREE_TIER_MODELS,
    GeminiCredential,
    GeminiFreeTierConfig,
    GeminiFreeTierProvider,
    GeminiTransport,
    UrllibGeminiTransport,
)
from careeros.intelligence.grounding import validate_grounded_response
from careeros.intelligence.models import (
    OUTPUT_SCHEMA_VERSION,
    PROMPT_VERSION,
    ApprovedCertificationContext,
    ApprovedEvidenceFact,
    ApprovedProjectContext,
    CandidateAssertion,
    GroundedInferenceResult,
    InferenceBudget,
    InferenceProviderMetadata,
    InferenceRequest,
    InferenceResponse,
    IntelligenceProvider,
    IntelligenceTaskType,
    PermittedCareerPreferences,
    ProviderKind,
    RenderedPrompt,
    ValidatedCandidateAssertion,
)
from careeros.intelligence.prompts import render_inference_prompt
from careeros.intelligence.service import run_grounded_intelligence
from careeros.intelligence.synthetic import build_synthetic_disclosable_snapshot

__all__ = [
    "OUTPUT_SCHEMA_VERSION",
    "PROMPT_VERSION",
    "VERIFIED_FREE_TIER_MODELS",
    "AIDisclosurePolicy",
    "AIEvaluationHarnessResult",
    "ApprovedCertificationContext",
    "ApprovedEvidenceFact",
    "ApprovedProjectContext",
    "CandidateAssertion",
    "DeterministicFallbackProvider",
    "EvaluationPillarResult",
    "GeminiCredential",
    "GeminiFreeTierConfig",
    "GeminiFreeTierProvider",
    "GeminiTransport",
    "GroundedInferenceResult",
    "InferenceBudget",
    "InferenceProviderMetadata",
    "InferenceRequest",
    "InferenceResponse",
    "InMemoryInferenceCache",
    "IntelligenceProvider",
    "IntelligenceTaskType",
    "PermittedCareerPreferences",
    "ProviderKind",
    "RenderedPrompt",
    "UrllibGeminiTransport",
    "ValidatedCandidateAssertion",
    "assert_no_sensitive_content",
    "build_disclosable_inference_request",
    "build_synthetic_disclosable_snapshot",
    "compute_inference_fingerprint",
    "render_inference_prompt",
    "run_cp5_ai_evaluation_harness",
    "run_grounded_intelligence",
    "validate_grounded_response",
]
