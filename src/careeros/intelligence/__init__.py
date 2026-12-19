"""Evidence-grounded AI intelligence and deterministic fallback (`MOD-04`)."""

from careeros.intelligence.cache import InMemoryInferenceCache, compute_inference_fingerprint
from careeros.intelligence.disclosure import (
    AIDisclosurePolicy,
    assert_no_sensitive_content,
    build_disclosable_inference_request,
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
    ApprovedEvidenceFact,
    ApprovedProjectContext,
    CandidateAssertion,
    GroundedInferenceResult,
    InferenceBudget,
    InferenceProvider,
    InferenceProviderMetadata,
    InferenceRequest,
    InferenceResponse,
    IntelligenceTaskType,
    PermittedCareerPreferences,
    ProviderKind,
    RenderedPrompt,
    ValidatedCandidateAssertion,
)
from careeros.intelligence.prompts import render_inference_prompt
from careeros.intelligence.service import run_grounded_intelligence

__all__ = [
    "OUTPUT_SCHEMA_VERSION",
    "PROMPT_VERSION",
    "VERIFIED_FREE_TIER_MODELS",
    "AIDisclosurePolicy",
    "ApprovedEvidenceFact",
    "ApprovedProjectContext",
    "CandidateAssertion",
    "DeterministicFallbackProvider",
    "GeminiCredential",
    "GeminiFreeTierConfig",
    "GeminiFreeTierProvider",
    "GeminiTransport",
    "GroundedInferenceResult",
    "InferenceBudget",
    "InferenceProvider",
    "InferenceProviderMetadata",
    "InferenceRequest",
    "InferenceResponse",
    "InMemoryInferenceCache",
    "IntelligenceTaskType",
    "PermittedCareerPreferences",
    "ProviderKind",
    "RenderedPrompt",
    "UrllibGeminiTransport",
    "ValidatedCandidateAssertion",
    "assert_no_sensitive_content",
    "build_disclosable_inference_request",
    "compute_inference_fingerprint",
    "render_inference_prompt",
    "run_grounded_intelligence",
    "validate_grounded_response",
]
