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
from careeros.intelligence.cache import compute_inference_fingerprint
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
from tests.test_intelligence_contracts_and_privacy import _disclosable_demo_snapshot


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


def _gemini_ok_bytes(inner_obj: dict[str, Any], *, finish_reason: str = "STOP") -> bytes:
    envelope = {
        "candidates": [
            {
                "finishReason": finish_reason,
                "content": {
                    "parts": [{"text": json.dumps(inner_obj)}],
                },
            }
        ]
    }
    return json.dumps(envelope).encode("utf-8")


# --- Group D: Gemini adapter & config ---


def test_group_d_gemini_config_rejects_paid_models_and_bad_endpoints() -> None:
    cfg = GeminiFreeTierConfig()
    assert cfg.enabled is False
    assert cfg.model == "gemini-2.5-flash"

    with pytest.raises(ValidationError):
        GeminiFreeTierConfig(model="gemini-1.5-pro-paid")

    with pytest.raises(ValidationError):
        GeminiFreeTierConfig(endpoint_base="http://evil.example.com/v1beta")

    cred = GeminiCredential("dummy-test-key-001")
    assert "dummy-test-key-001" not in repr(cred)
    assert "dummy-test-key-001" not in str(cred)
    with pytest.raises(InferenceError):
        GeminiCredential("   ")


def test_group_d_gemini_success_and_urllib_transport_paths() -> None:
    snap = _disclosable_demo_snapshot()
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
                "text": "Built Telemetry Core using Python.",
                "evidence_ids": ["ev_synth_01"],
                "technologies": ["Python"],
                "target_project_id": "proj_telemetry",
            }
        ],
        "missing_information": [],
    }
    transport = _StubGeminiTransport([(200, {}, _gemini_ok_bytes(inner))])
    provider = GeminiFreeTierProvider(
        config=GeminiFreeTierConfig(enabled=True),
        credential=GeminiCredential("test-key-123"),
        transport=transport,
    )
    res = provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
    assert transport.calls == 1
    assert transport.last_api_key == "test-key-123"
    assert res.metadata.provider == ProviderKind.GEMINI_FREE
    assert res.candidates[0].assertion_id == "gem_1"

    # UrllibGeminiTransport mocked urlopen paths
    ut = UrllibGeminiTransport()
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.status = 200
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = b'{"ok":true}'
    with patch("careeros.intelligence.gemini.urllib.request.urlopen", return_value=mock_resp):
        st, hdrs, body = ut.post_json(
            url="https://generativelanguage.googleapis.com/v1beta/models/x:generateContent",
            api_key="k",
            body={},
            timeout_seconds=5.0,
            max_response_bytes=100,
        )
    assert st == 200 and hdrs["content-type"] == "application/json" and body == b'{"ok":true}'

    # Oversized wire read
    mock_resp.read.return_value = b"x" * 101
    with patch("careeros.intelligence.gemini.urllib.request.urlopen", return_value=mock_resp):
        with pytest.raises(InferenceError) as exc_big:
            ut.post_json(
                url="https://generativelanguage.googleapis.com/v1beta/models/x:generateContent",
                api_key="k",
                body={},
                timeout_seconds=5.0,
                max_response_bytes=100,
            )
        assert exc_big.value.code == "RESPONSE_TOO_LARGE"

    # HTTPError and URLError
    http_err = urllib.error.HTTPError(
        "https://generativelanguage.googleapis.com", 429, "Too Many", {}, BytesIO()
    )
    with patch("careeros.intelligence.gemini.urllib.request.urlopen", side_effect=http_err):
        st_429, _, _ = ut.post_json(
            url="https://generativelanguage.googleapis.com/v1beta/models/x:generateContent",
            api_key="k",
            body={},
            timeout_seconds=5.0,
            max_response_bytes=100,
        )
    assert st_429 == 429

    with patch(
        "careeros.intelligence.gemini.urllib.request.urlopen",
        side_effect=urllib.error.URLError("timeout"),
    ):
        with pytest.raises(InferenceError) as exc_net:
            ut.post_json(
                url="https://generativelanguage.googleapis.com/v1beta/models/x:generateContent",
                api_key="k",
                body={},
                timeout_seconds=5.0,
                max_response_bytes=100,
            )
        assert exc_net.value.code == "PROVIDER_TRANSPORT_ERROR"


# --- Group E: malformed JSON, duplicate keys, fabricated metrics, wrong evidence ---


def test_group_e_malformed_and_duplicate_key_provider_responses() -> None:
    snap = _disclosable_demo_snapshot()
    req = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS
    )
    prompt = render_inference_prompt(req)

    bad_bodies = [
        (b"\xff\xfe", "INVALID_PROVIDER_JSON"),
        (b'{"candidates": [], "candidates": []}', "INVALID_PROVIDER_JSON"),
        (b'{"candidates": []}', "EMPTY_PROVIDER_RESPONSE"),
        (_gemini_ok_bytes({}, finish_reason="SAFETY"), "SAFETY_BLOCKED"),
        (_gemini_ok_bytes({}, finish_reason="MAX_TOKENS"), "TRUNCATED_RESPONSE"),
        (_gemini_ok_bytes({"output_schema_version": "0.0.1"}), "SCHEMA_VERSION_MISMATCH"),
    ]
    for raw_bytes, expected_code in bad_bodies:
        provider = GeminiFreeTierProvider(
            config=GeminiFreeTierConfig(enabled=True),
            credential=GeminiCredential("test-key"),
            transport=_StubGeminiTransport([(200, {}, raw_bytes)]),
        )
        with pytest.raises(InferenceError) as exc_bad:
            provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
        assert exc_bad.value.code == expected_code


def test_group_e_grounding_rejects_fabricated_metrics_and_unsupported_tech() -> None:
    snap = _disclosable_demo_snapshot()
    req = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION
    )
    fp = compute_inference_fingerprint(
        req,
        provider=ProviderKind.GEMINI_FREE,
        model="gemini-2.5-flash",
        policy_version="2026.12.20",
    )
    resp = InferenceResponse(
        candidates=[
            CandidateAssertion(
                assertion_id="ok_1",
                kind="career_bullet",
                text="Built Telemetry Core with Python.",
                evidence_ids=["ev_synth_01"],
                technologies=["Python"],
                target_project_id="proj_telemetry",
            ),
            CandidateAssertion(
                assertion_id="bad_metric",
                kind="career_bullet",
                text="Improved latency by 45% for 100k users.",
                evidence_ids=["ev_synth_01"],
                technologies=["Python"],
                target_project_id="proj_telemetry",
            ),
            CandidateAssertion(
                assertion_id="bad_tech",
                kind="career_bullet",
                text="Built Telemetry Core with Kubernetes.",
                evidence_ids=["ev_synth_01"],
                technologies=["Kubernetes"],
                target_project_id="proj_telemetry",
            ),
            CandidateAssertion(
                assertion_id="bad_no_ev",
                kind="claim",
                text="Built something.",
                evidence_ids=[],
            ),
        ],
        metadata=InferenceProviderMetadata(
            provider=ProviderKind.GEMINI_FREE,
            model="gemini-2.5-flash",
            prompt_version=req.prompt_version,
            output_schema_version=req.output_schema_version,
        ),
    )
    grounded = validate_grounded_response(resp, request=req, snapshot=snap, fingerprint=fp)
    assert [c.assertion_id for c in grounded.validated_claims] == ["ok_1"]
    assert len(grounded.rejected_claims) == 3


# --- Group F: timeouts, retries, auth errors, rate limits, fallback ---


def test_group_f_auth_never_retried_and_rate_limit_falls_back() -> None:
    snap = _disclosable_demo_snapshot()

    # 401 never retried, falls back cleanly in run_grounded_intelligence
    t_auth = _StubGeminiTransport([(401, {}, b"")])
    p_auth = GeminiFreeTierProvider(
        config=GeminiFreeTierConfig(enabled=True),
        credential=GeminiCredential("k"),
        transport=t_auth,
    )
    res_auth = run_grounded_intelligence(
        snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        primary_provider=p_auth,
        primary_provider_kind=ProviderKind.GEMINI_FREE,
        primary_model_id="gemini-2.5-flash",
    )
    assert t_auth.calls == 1
    assert res_auth.metadata.used_fallback is True
    assert res_auth.metadata.provider == ProviderKind.DETERMINISTIC

    # 429 retries up to max_retries then falls back
    sleeps: list[float] = []
    t_429 = _StubGeminiTransport(
        [(429, {"retry-after": "1"}, b""), (429, {}, b""), (429, {}, b"")]
    )
    p_429 = GeminiFreeTierProvider(
        config=GeminiFreeTierConfig(enabled=True),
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
        primary_provider_kind=ProviderKind.GEMINI_FREE,
        primary_model_id="gemini-2.5-flash",
        clock=lambda: 100.0,
    )
    assert t_429.calls == 3
    assert sleeps == [1.0, 2.0]
    assert res_429.metadata.used_fallback is True

    # Disabled provider falls back cleanly with zero transport calls
    t_disabled = _StubGeminiTransport([])
    p_disabled = GeminiFreeTierProvider(
        config=GeminiFreeTierConfig(enabled=False),
        transport=t_disabled,
    )
    res_dis = run_grounded_intelligence(
        snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        primary_provider=p_disabled,
    )
    assert t_disabled.calls == 0
    assert res_dis.metadata.used_fallback is True
