"""Canonical inference fingerprinting and current-state revalidating cache (`F-053`, `FIX-005`)."""

from __future__ import annotations

import hashlib
import json

from careeros.errors import PrivacyViolationError
from careeros.intelligence.disclosure import (
    AIDisclosurePolicy,
    build_disclosable_inference_request,
)
from careeros.intelligence.grounding import validate_grounded_response
from careeros.intelligence.models import (
    GroundedInferenceResult,
    InferenceRequest,
    InferenceResponse,
    ProviderKind,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.knowledge.snapshot import KnowledgeSnapshot


def compute_inference_fingerprint(
    request: InferenceRequest,
    *,
    provider: ProviderKind,
    model: str,
    policy_version: str,
    disclosure_policy: AIDisclosurePolicy | None = None,
) -> Sha256Digest:
    """Compute canonical SHA-256 fingerprint bound to disclosure policy, budget & model."""
    active_disclosure = disclosure_policy or AIDisclosurePolicy()
    payload = {
        "task_type": request.task_type.value,
        "destination": request.destination.value,
        "approved_evidence": [e.model_dump(mode="json") for e in request.approved_evidence],
        "approved_projects": [p.model_dump(mode="json") for p in request.approved_projects],
        "approved_certifications": [
            c.model_dump(mode="json") for c in request.approved_certifications
        ],
        "preferences": request.preferences.model_dump(mode="json"),
        "prompt_version": request.prompt_version,
        "output_schema_version": request.output_schema_version,
        "provider": provider.value,
        "model": model,
        "policy_version": policy_version,
        "disclosure_policy": active_disclosure.model_dump(mode="json"),
        "budget": {
            "max_output_chars": request.budget.max_output_chars,
            "max_output_tokens": request.budget.max_output_tokens,
        },
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class InMemoryInferenceCache:
    """Bounded in-memory cache that reconstructs and revalidates snapshot eligibility."""

    def __init__(self, *, max_entries: int = 128) -> None:
        if max_entries < 1 or max_entries > 10_000:
            raise ValueError("max_entries must be between 1 and 10,000.")
        self._max_entries = max_entries
        self._entries: dict[str, InferenceResponse] = {}

    def put(self, fingerprint: Sha256Digest, response: InferenceResponse) -> None:
        """Store validated provider response under canonical fingerprint."""
        if len(self._entries) >= self._max_entries and fingerprint not in self._entries:
            oldest_key = next(iter(self._entries), None)
            if oldest_key is not None:
                self._entries.pop(oldest_key, None)
        self._entries[fingerprint] = response

    def get_validated(
        self,
        fingerprint: Sha256Digest,
        *,
        request: InferenceRequest,
        snapshot: KnowledgeSnapshot,
        disclosure_policy: AIDisclosurePolicy | None = None,
        policy_version: str = "2026.12.20",
    ) -> GroundedInferenceResult | None:
        """Reconstruct current eligibility from snapshot and revalidate before returning."""
        cached = self._entries.get(fingerprint)
        if cached is None:
            return None

        total_cached_chars = sum(len(c.text) for c in cached.candidates)
        if total_cached_chars > request.budget.max_output_chars:
            self._entries.pop(fingerprint, None)
            return None

        try:
            current_req = build_disclosable_inference_request(
                snapshot,
                task_type=request.task_type,
                destination=request.destination,
                preferences=request.preferences,
                budget=request.budget,
                policy=disclosure_policy,
            )
        except PrivacyViolationError:
            self._entries.pop(fingerprint, None)
            return None

        current_fp = compute_inference_fingerprint(
            current_req,
            provider=cached.metadata.provider,
            model=cached.metadata.model,
            policy_version=policy_version,
            disclosure_policy=disclosure_policy,
        )
        if current_fp != fingerprint:
            self._entries.pop(fingerprint, None)
            return None

        try:
            grounded = validate_grounded_response(
                cached,
                request=current_req,
                snapshot=snapshot,
                fingerprint=fingerprint,
            )
        except ValueError:
            self._entries.pop(fingerprint, None)
            return None

        if grounded.rejected_claims:
            self._entries.pop(fingerprint, None)
            return None

        updated_meta = grounded.metadata.model_copy(update={"cache_hit": True, "requests_used": 0})
        return grounded.model_copy(update={"metadata": updated_meta})
