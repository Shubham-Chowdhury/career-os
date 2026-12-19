"""Canonical inference fingerprinting and revalidated in-memory cache (`MOD-04`)."""

from __future__ import annotations

import hashlib
import json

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
) -> Sha256Digest:
    """Compute canonical SHA-256 fingerprint over sanitised input, prompt, model, and policy."""
    payload = {
        "task_type": request.task_type.value,
        "approved_evidence": [e.model_dump(mode="json") for e in request.approved_evidence],
        "approved_projects": [p.model_dump(mode="json") for p in request.approved_projects],
        "preferences": request.preferences.model_dump(mode="json"),
        "prompt_version": request.prompt_version,
        "output_schema_version": request.output_schema_version,
        "provider": provider.value,
        "model": model,
        "policy_version": policy_version,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class InMemoryInferenceCache:
    """In-memory inference cache that revalidates entries against current evidence on read."""

    def __init__(self) -> None:
        self._entries: dict[str, InferenceResponse] = {}

    def put(self, fingerprint: Sha256Digest, response: InferenceResponse) -> None:
        """Store raw validated provider response under canonical fingerprint."""
        self._entries[fingerprint] = response

    def get_validated(
        self,
        fingerprint: Sha256Digest,
        *,
        request: InferenceRequest,
        snapshot: KnowledgeSnapshot,
    ) -> GroundedInferenceResult | None:
        """Return revalidated result if cached and still grounded in current snapshot."""
        cached = self._entries.get(fingerprint)
        if cached is None:
            return None
        try:
            grounded = validate_grounded_response(
                cached,
                request=request,
                snapshot=snapshot,
                fingerprint=fingerprint,
            )
        except ValueError:
            self._entries.pop(fingerprint, None)
            return None

        # If any previously valid claim became rejected due to revoked/stale evidence, invalidate
        if grounded.rejected_claims:
            self._entries.pop(fingerprint, None)
            return None

        updated_meta = grounded.metadata.model_copy(update={"cache_hit": True, "requests_used": 0})
        return grounded.model_copy(update={"metadata": updated_meta})
