"""Tests for Gemini adapter (mocked transport), grounding validation, and failure/fallback."""

from __future__ import annotations

import json
import urllib.error
from io import BytesIO
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

from careeros.errors import InferenceError
from careeros.intelligence import build_synthetic_disclosable_snapshot
from careeros.intelligence.cache import InMemoryInferenceCache, compute_inference_fingerprint
from careeros.intelligence.disclosure import build_disclosable_inference_request
from careeros.intelligence.gemini import (
    GeminiCredential,
    GeminiFreeTierConfig,
    GeminiFreeTierProvider,
    UrllibGeminiTransport,
)
from careeros.intelligence.grounding import validate_grounded_response
from careeros.intelligence.models import (
    OUTPUT_SCHEMA_VERSION,
    CandidateAssertion,
    InferenceBudget,
    InferenceProviderMetadata,
    InferenceResponse,
    IntelligenceTaskType,
    ProviderKind,
)
from careeros.intelligence.prompts import render_inference_prompt
from careeros.intelligence.service import run_grounded_intelligence
from careeros.knowledge.enums import ContributionScope, VerificationState


class _StubGeminiTransport:
    def __init__(self, responses: list[tuple[int, dict[str, str], bytes]]) -> None:
        self._responses = list(responses)
        self.calls = 0
        self.last_api_key: str | None = None

    def post_json(
        self,
        *,
        url: str,
        api_key: str,
        body: dict[str, Any],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        del url, body, timeout_seconds, max_response_bytes
        self.calls += 1
        self.last_api_key = api_key
        return self._responses.pop(0)


def _enabled_config() -> GeminiFreeTierConfig:
    return GeminiFreeTierConfig(
        enabled=True,
        free_tier_verified=True,
        billing_protection_verified=True,
        disclosure_authorised=True,
    )


def _gemini_ok_bytes(inner_obj: dict[str, Any], *, finish_reason: str = "STOP") -> bytes:
    envelope = {
        "candidates": [
            {
                "finishReason": finish_reason,
                "content": {"parts": [{"text": json.dumps(inner_obj)}]},
            }
        ]
    }
    return json.dumps(envelope).encode("utf-8")


def test_group_d_gemini_zero_cost_gate_and_endpoint_validation() -> None:
    cfg = GeminiFreeTierConfig()
    assert cfg.enabled is False
    assert cfg.model == "gemini-2.5-flash"

    with pytest.raises(ValidationError):
        GeminiFreeTierConfig(model="gemini-1.5-pro-paid")

    for bad_ep in [
        "http://generativelanguage.googleapis.com/v1beta",
        "https://generativelanguage.googleapis.com:8443/v1beta",
        "https://user:pass@generativelanguage.googleapis.com/v1beta",
        "https://generativelanguage.googleapis.com/v1beta?x=1",
        "https://evil.example.com/v1beta",
    ]:
        with pytest.raises(ValidationError):
            GeminiFreeTierConfig(endpoint_base=bad_ep)

    # F-058: enabled=True without verified zero-cost gate still refuses to run
    snap = build_synthetic_disclosable_snapshot()
    req = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS
    )
    prompt = render_inference_prompt(req)
    p_unverified = GeminiFreeTierProvider(
        config=GeminiFreeTierConfig(enabled=True),
        credential=GeminiCredential("dummy-key"),
        transport=_StubGeminiTransport([]),
    )
    with pytest.raises(InferenceError) as exc_gate:
        p_unverified.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
    assert exc_gate.value.code == "ZERO_COST_GATE_UNVERIFIED"


def test_group_d_gemini_success_and_redirect_rejection() -> None:
    snap = build_synthetic_disclosable_snapshot()
    req = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION
    )
    prompt = render_inference_prompt(req)
    inner = {
        "output_schema_version": OUTPUT_SCHEMA_VERSION,
        "candidates": [
            {
                "assertion_id": "gem_1",
                "kind": "career_bullet",
                "subject_id": "proj_telemetry",
                "fact_type": "personal_contribution",
                "contribution_scope": "individual_contribution",
                "text": "Implemented Telemetry Core using Python.",
                "evidence_ids": ["ev_synth_01"],
                "technologies": ["Python"],
                "target_project_id": "proj_telemetry",
            }
        ],
        "missing_information": [],
    }
    transport = _StubGeminiTransport([(200, {}, _gemini_ok_bytes(inner))])
    provider = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("test-key-123"),
        transport=transport,
    )
    res = provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
    assert transport.calls == 1
    assert transport.last_api_key == "test-key-123"
    assert res.metadata.provider == ProviderKind.GEMINI_FREE

    # UrllibGeminiTransport blocks bad origin and redirects
    ut = UrllibGeminiTransport()
    with pytest.raises(InferenceError) as exc_url:
        ut.post_json(
            url="https://evil.example.com/v1beta/models/x:generateContent",
            api_key="k",
            body={},
            timeout_seconds=5.0,
            max_response_bytes=100,
        )
    assert exc_url.value.code == "INVALID_URL"

    mock_opener = MagicMock()
    mock_opener.open.side_effect = InferenceError("Redirect blocked", code="REDIRECT_REJECTED")
    url_ep = "https://generativelanguage.googleapis.com/v1beta/models/x:generateContent"
    with patch(
        "careeros.intelligence.gemini.urllib.request.build_opener",
        return_value=mock_opener,
    ):
        with pytest.raises(InferenceError) as exc_redir:
            ut.post_json(
                url=url_ep,
                api_key="k",
                body={},
                timeout_seconds=5.0,
                max_response_bytes=100,
            )
        assert exc_redir.value.code == "REDIRECT_REJECTED"

    # HTTPError and URLError
    http_err = urllib.error.HTTPError(
        "https://generativelanguage.googleapis.com", 429, "Too Many", {}, BytesIO()
    )
    mock_opener.open.side_effect = http_err
    with patch(
        "careeros.intelligence.gemini.urllib.request.build_opener",
        return_value=mock_opener,
    ):
        st_429, _, _ = ut.post_json(
            url=url_ep,
            api_key="k",
            body={},
            timeout_seconds=5.0,
            max_response_bytes=100,
        )
    assert st_429 == 429


def test_group_e_malformed_nested_responses_and_adversarial_grounding() -> None:
    snap = build_synthetic_disclosable_snapshot()
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    prompt = render_inference_prompt(req)

    bad_bodies = [
        (b"\xff\xfe", "INVALID_PROVIDER_JSON"),
        (b'{"candidates": [], "candidates": []}', "INVALID_PROVIDER_JSON"),
        (b'{"candidates": []}', "EMPTY_PROVIDER_RESPONSE"),
        (b'{"candidates": ["not_a_dict"]}', "INVALID_PROVIDER_JSON"),
        (_gemini_ok_bytes({}, finish_reason="SAFETY"), "SAFETY_BLOCKED"),
        (_gemini_ok_bytes({}, finish_reason="MAX_TOKENS"), "TRUNCATED_RESPONSE"),
        (_gemini_ok_bytes({}, finish_reason="UNKNOWN_REASON"), "UNSUPPORTED_FINISH_REASON"),
        (_gemini_ok_bytes({"output_schema_version": "0.0.1"}), "SCHEMA_VERSION_MISMATCH"),
        (
            _gemini_ok_bytes(
                {
                    "output_schema_version": OUTPUT_SCHEMA_VERSION,
                    "candidates": [],
                    "missing_information": None,
                }
            ),
            "INVALID_PROVIDER_JSON",
        ),
        (
            _gemini_ok_bytes(
                {
                    "output_schema_version": OUTPUT_SCHEMA_VERSION,
                    "candidates": [],
                    "missing_information": [123],
                }
            ),
            "INVALID_PROVIDER_JSON",
        ),
    ]
    for raw_bytes, expected_code in bad_bodies:
        provider = GeminiFreeTierProvider(
            config=_enabled_config(),
            credential=GeminiCredential("test-key"),
            transport=_StubGeminiTransport([(200, {}, raw_bytes)]),
        )
        with pytest.raises(InferenceError) as exc_bad:
            provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
        assert exc_bad.value.code == expected_code

    # F-050 adversarial claims must all be rejected
    fp = compute_inference_fingerprint(
        req,
        provider=ProviderKind.GEMINI_FREE,
        model="gemini-2.5-flash",
        policy_version="2026.12.20",
    )
    adversarial_texts = [
        "Built a Kubernetes platform",
        "Led a global engineering team",
        "Used by multinational organisations",
        "Reduced latency by forty percent",
        "Award-winning enterprise platform",
        "Built a production system for thousands of clients",
        "Contact owner.canary@example.com for details",
    ]
    cands = [
        CandidateAssertion(
            assertion_id=f"adv_{idx}",
            kind="career_bullet",
            text=txt,
            evidence_ids=["ev_synth_01"],
            technologies=["Python"],
            target_project_id="proj_telemetry",
        )
        for idx, txt in enumerate(adversarial_texts)
    ]
    resp = InferenceResponse(
        candidates=cands,
        metadata=InferenceProviderMetadata(
            provider=ProviderKind.GEMINI_FREE,
            model="gemini-2.5-flash",
            prompt_version=req.prompt_version,
            output_schema_version=req.output_schema_version,
        ),
    )
    grounded = validate_grounded_response(resp, request=req, snapshot=snap, fingerprint=fp)
    assert grounded.validated_claims == []
    assert len(grounded.rejected_claims) == len(adversarial_texts)
    assert "owner.canary@example.com" not in grounded.model_dump_json()

    # VerificationState.EXTRACTED cannot establish verified claims
    extracted_snap = snap.model_copy(
        update={
            "evidence": [
                e.model_copy(update={"verification_state": VerificationState.EXTRACTED})
                if e.id == "ev_synth_01"
                else e
                for e in snap.evidence
            ]
        }
    )
    ok_cand = CandidateAssertion(
        assertion_id="ok_1",
        kind="career_bullet",
        fact_type="personal_contribution",
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        text="Implemented Telemetry Core using Python.",
        evidence_ids=["ev_synth_01"],
        technologies=["Python"],
        target_project_id="proj_telemetry",
    )
    grounded_ext = validate_grounded_response(
        InferenceResponse(candidates=[ok_cand], metadata=resp.metadata),
        request=req,
        snapshot=extracted_snap,
        fingerprint=fp,
    )
    assert grounded_ext.validated_claims == []
    assert len(grounded_ext.rejected_claims) == 1


def test_group_f_auth_rate_limit_and_fallback_cache_isolation() -> None:
    snap = build_synthetic_disclosable_snapshot()
    cache = InMemoryInferenceCache()

    t_auth = _StubGeminiTransport([(401, {}, b"")])
    p_auth = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("k"),
        transport=t_auth,
    )
    res_auth = run_grounded_intelligence(
        snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        primary_provider=p_auth,
        cache=cache,
    )
    assert t_auth.calls == 1
    assert res_auth.metadata.used_fallback is True
    assert res_auth.metadata.provider == ProviderKind.DETERMINISTIC

    # F-059: Fallback was NOT cached under Gemini fingerprint; Gemini recovery succeeds!
    inner = {
        "output_schema_version": OUTPUT_SCHEMA_VERSION,
        "candidates": [
            {
                "assertion_id": "gem_rec_1",
                "kind": "project_summary",
                "subject_id": "proj_telemetry",
                "fact_type": "project_summary",
                "text": "Telemetry Core processes streaming metrics.",
                "evidence_ids": ["ev_synth_01"],
                "technologies": ["Python"],
                "target_project_id": "proj_telemetry",
            }
        ],
        "missing_information": [],
    }
    t_rec = _StubGeminiTransport([(200, {}, _gemini_ok_bytes(inner))])
    p_rec = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("k"),
        transport=t_rec,
    )
    res_rec = run_grounded_intelligence(
        snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        primary_provider=p_rec,
        cache=cache,
    )
    assert t_rec.calls == 1
    assert res_rec.metadata.provider == ProviderKind.GEMINI_FREE
    assert res_rec.metadata.used_fallback is False

    # 429 retries bounded then falls back
    sleeps: list[float] = []
    t_429 = _StubGeminiTransport(
        [(429, {"retry-after": "1"}, b""), (429, {}, b""), (429, {}, b"")]
    )
    p_429 = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("k"),
        transport=t_429,
        clock=lambda: 100.0,
        sleeper=sleeps.append,
    )
    res_429 = run_grounded_intelligence(
        snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        budget=InferenceBudget(max_requests=3, max_retries=2, max_total_retry_wait_seconds=5.0),
        primary_provider=p_429,
        clock=lambda: 100.0,
    )
    assert t_429.calls == 3
    assert sleeps == [1.0, 2.0]
    assert res_429.metadata.used_fallback is True
