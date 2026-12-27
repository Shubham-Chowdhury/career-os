"""Tests for Gemini adapter (mocked transport), grounding validation, and failure/fallback."""

from __future__ import annotations

import email.message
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
    _NoRedirectHandler,
    build_gemini_response_schema,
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
        self.last_body: dict[str, Any] = {}

    def post_json(
        self,
        *,
        url: str,
        api_key: str,
        body: dict[str, Any],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        del url, timeout_seconds, max_response_bytes
        self.last_body = body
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
    assert cfg.model == "gemini-helium"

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
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    prompt = render_inference_prompt(req)
    p_unverified = GeminiFreeTierProvider(
        config=GeminiFreeTierConfig(enabled=True),
        credential=GeminiCredential("dummy-key"),
        transport=_StubGeminiTransport([]),
    )
    with pytest.raises(InferenceError) as exc_gate:
        p_unverified.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
    assert exc_gate.value.code == "ZERO_COST_GATE_UNVERIFIED"


@pytest.mark.parametrize("model", ["gemini-helium", "gemini-2.5-flash-lite"])
def test_free_tier_generation_config_by_model(model: str) -> None:
    snap = build_synthetic_disclosable_snapshot()
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    prompt = render_inference_prompt(req)
    inner = {
        "output_schema_version": OUTPUT_SCHEMA_VERSION,
        "candidates": [],
        "missing_information": [],
    }
    transport = _StubGeminiTransport([(200, {}, _gemini_ok_bytes(inner))])
    provider = GeminiFreeTierProvider(
        config=GeminiFreeTierConfig(
            enabled=True,
            free_tier_verified=True,
            billing_protection_verified=True,
            disclosure_authorised=True,
            model=model,
        ),
        credential=GeminiCredential("test-key"),
        transport=transport,
    )
    response = provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
    config = transport.last_body["generationConfig"]
    assert config["responseMimeType"] == "application/json"
    assert config["responseSchema"] == build_gemini_response_schema()
    assert config["maxOutputTokens"] == req.budget.max_output_tokens
    if model == "gemini-helium":
        assert "temperature" not in config
        assert config["thinkingConfig"] == {"thinkingLevel": "MINIMAL", "includeThoughts": False}
    else:
        assert config["temperature"] == 0.1
        assert "thinkingConfig" not in config
    assert response.metadata.model == model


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
        "https://generativelanguage.googleapis.com",
        429,
        "Too Many",
        email.message.Message(),
        BytesIO(),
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
                "text": "Deterministic log aggregation pipeline in Python.",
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
    t_429 = _StubGeminiTransport([(429, {"retry-after": "1"}, b""), (429, {}, b""), (429, {}, b"")])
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
    assert res_429.metadata.requests_used == 3


def test_group_g_adversarial_grounding_and_certification() -> None:
    snap = build_synthetic_disclosable_snapshot(include_disclosable_cert=True)
    req_proj = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS
    )
    req_bullet = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION
    )
    req_cert = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.CERTIFICATION_SUMMARY
    )
    fp_proj = compute_inference_fingerprint(
        req_proj, provider=ProviderKind.GEMINI_FREE, model="gemini-2.5-flash", policy_version="1"
    )
    fp_bullet = compute_inference_fingerprint(
        req_bullet, provider=ProviderKind.GEMINI_FREE, model="gemini-2.5-flash", policy_version="1"
    )
    fp_cert = compute_inference_fingerprint(
        req_cert, provider=ProviderKind.GEMINI_FREE, model="gemini-2.5-flash", policy_version="1"
    )
    meta = InferenceProviderMetadata(
        provider=ProviderKind.GEMINI_FREE,
        model="gemini-2.5-flash",
        prompt_version=req_proj.prompt_version,
        output_schema_version=req_proj.output_schema_version,
        sanitised_warnings=["Contact leak.meta@example.com"],
    )

    # 1. Controlled rendering mismatch & cross-project / superset rejections
    bad_cands = [
        CandidateAssertion(
            assertion_id="bad_render",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            factual_value="Synthetic Telemetry Pipeline",
            text="Fabricated summary for Synthetic Telemetry Pipeline.",
            evidence_ids=["ev_synth_01"],
            technologies=["Python"],
            target_project_id="proj_telemetry",
        ),
        CandidateAssertion(
            assertion_id="cross_proj",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            text="Deterministic log aggregation pipeline in Python.",
            evidence_ids=["ev_synth_01"],
            technologies=["Python"],
            target_project_id="proj_other",
        ),
        CandidateAssertion(
            assertion_id="bad_tech",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            text="Deterministic log aggregation pipeline in Python.",
            evidence_ids=["ev_synth_01"],
            technologies=["Python", "Rust"],
            target_project_id="proj_telemetry",
        ),
        CandidateAssertion(
            assertion_id="bad_ev",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            text="Deterministic log aggregation pipeline in Python.",
            evidence_ids=["ev_synth_01", "ev_extra"],
            technologies=["Python"],
            target_project_id="proj_telemetry",
        ),
        # Test B — Semantic grounding rejection: valid schema fact_type inappropriate for task
        CandidateAssertion(
            assertion_id="bad_fact_type",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="technology_usage",
            text="Deterministic log aggregation pipeline in Python.",
            evidence_ids=["ev_synth_01"],
            technologies=["Python"],
            target_project_id="proj_telemetry",
        ),
        # Test C — Factual value manipulation
        CandidateAssertion(
            assertion_id="bad_fact_val",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            factual_value="Wrong Title",
            text="Deterministic log aggregation pipeline in Python.",
            evidence_ids=["ev_synth_01"],
            technologies=["Python"],
            target_project_id="proj_telemetry",
        ),
    ]
    # Test A — Schema rejection via model_validate()
    with pytest.raises(ValidationError):
        CandidateAssertion.model_validate(
            {
                "assertion_id": "bad_schema",
                "kind": "project_summary",
                "subject_id": "proj_telemetry",
                "fact_type": "wrong_type",
                "text": "Deterministic log aggregation pipeline in Python.",
                "evidence_ids": ["ev_synth_01"],
                "technologies": ["Python"],
                "target_project_id": "proj_telemetry",
            }
        )
    res_bad = validate_grounded_response(
        InferenceResponse(
            candidates=bad_cands,
            missing_information=["leak.miss@example.com"],
            warnings=["leak.warn@example.com"],
            metadata=meta,
        ),
        request=req_proj,
        snapshot=snap,
        fingerprint=fp_proj,
    )
    assert res_bad.validated_claims == []
    assert len(res_bad.rejected_claims) == len(bad_cands)
    dumped = res_bad.model_dump_json()
    assert "leak.meta@example.com" not in dumped
    assert "leak.miss@example.com" not in dumped
    assert "leak.warn@example.com" not in dumped

    # 2. Valid controlled rendering for CAREER_BULLET_GENERATION (individual + team)
    valid_bullet = CandidateAssertion(
        assertion_id="ok_bullet",
        kind="career_bullet",
        subject_id="proj_telemetry",
        fact_type="personal_contribution",
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        text="Implemented Synthetic Telemetry Pipeline using Python.",
        evidence_ids=["ev_synth_01"],
        technologies=["Python"],
        target_project_id="proj_telemetry",
    )
    res_bullet = validate_grounded_response(
        InferenceResponse(candidates=[valid_bullet], metadata=meta),
        request=req_bullet,
        snapshot=snap,
        fingerprint=fp_bullet,
    )
    assert len(res_bullet.validated_claims) == 1

    # Team/unspecified scope uses technology_usage controlled rendering
    team_snap = snap.model_copy(
        update={
            "evidence": [
                e.model_copy(
                    update={"contribution_scope": ContributionScope.PROJECT_IMPLEMENTATION}
                )
                if e.id == "ev_synth_01"
                else e
                for e in snap.evidence
            ]
        }
    )
    req_team = build_disclosable_inference_request(
        team_snap, task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION
    )
    fp_team = compute_inference_fingerprint(
        req_team, provider=ProviderKind.GEMINI_FREE, model="gemini-2.5-flash", policy_version="1"
    )
    valid_team = CandidateAssertion(
        assertion_id="ok_team",
        kind="career_bullet",
        subject_id="proj_telemetry",
        fact_type="technology_usage",
        contribution_scope=ContributionScope.PROJECT_IMPLEMENTATION,
        text="Project 'Synthetic Telemetry Pipeline' uses Python.",
        evidence_ids=["ev_synth_01"],
        technologies=["Python"],
        target_project_id="proj_telemetry",
    )
    # Test E — PROJECT_IMPLEMENTATION cannot be turned into personal_contribution
    forbad_scope_cand = CandidateAssertion(
        assertion_id="bad_scope_personal",
        kind="career_bullet",
        subject_id="proj_telemetry",
        fact_type="personal_contribution",
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        text="Implemented Synthetic Telemetry Pipeline using Python.",
        evidence_ids=["ev_synth_01"],
        technologies=["Python"],
        target_project_id="proj_telemetry",
    )
    res_team = validate_grounded_response(
        InferenceResponse(candidates=[valid_team, forbad_scope_cand], metadata=meta),
        request=req_team,
        snapshot=team_snap,
        fingerprint=fp_team,
    )
    assert len(res_team.validated_claims) == 1
    assert len(res_team.rejected_claims) == 1

    # UNSPECIFIED scope also cannot be converted into personal_contribution
    unspec_snap = snap.model_copy(
        update={
            "evidence": [
                e.model_copy(update={"contribution_scope": ContributionScope.UNSPECIFIED})
                if e.id == "ev_synth_01"
                else e
                for e in snap.evidence
            ]
        }
    )
    req_unspec = build_disclosable_inference_request(
        unspec_snap, task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION
    )
    fp_unspec = compute_inference_fingerprint(
        req_unspec,
        provider=ProviderKind.GEMINI_FREE,
        model="gemini-2.5-flash",
        policy_version="1",
    )
    res_unspec = validate_grounded_response(
        InferenceResponse(candidates=[forbad_scope_cand], metadata=meta),
        request=req_unspec,
        snapshot=unspec_snap,
        fingerprint=fp_unspec,
    )
    assert res_unspec.validated_claims == []
    assert len(res_unspec.rejected_claims) == 1

    # 3. Valid CERTIFICATION_SUMMARY + wrong cert rejection
    cert_ok = CandidateAssertion(
        assertion_id="ok_cert",
        kind="certification_summary",
        subject_id="cert_synth_pub_01",
        fact_type="certification_summary",
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        text=(
            "Certification 'Synthetic Cloud Systems Credential' issued by "
            "Synthetic Engineering Guild on 2026-06-01, expires 2028-06-01."
        ),
        evidence_ids=["ev_synth_cert_issuer"],
    )
    cert_wrong = cert_ok.model_copy(
        update={"assertion_id": "bad_cert", "text": "Fabricated cert text."}
    )
    res_cert = validate_grounded_response(
        InferenceResponse(candidates=[cert_ok, cert_wrong], metadata=meta),
        request=req_cert,
        snapshot=snap,
        fingerprint=fp_cert,
    )
    assert len(res_cert.validated_claims) == 1
    assert len(res_cert.rejected_claims) == 1


def test_group_h_gemini_error_branches_and_transport() -> None:
    snap = build_synthetic_disclosable_snapshot()
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    prompt = render_inference_prompt(req)

    # Empty credential rejected
    with pytest.raises(InferenceError):
        GeminiCredential("   ")

    # Missing credential at generate()
    p_nocred = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=None,
        transport=_StubGeminiTransport([]),
    )
    with pytest.raises(InferenceError) as exc_nc:
        p_nocred.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
    assert exc_nc.value.code == "MISSING_CREDENTIALS"

    # Non-dict JSON envelope, deep JSON, 404, 500, malformed retry-after, timeout, deadline
    deep_json: Any = {"a": 1}
    for _ in range(35):
        deep_json = {"nested": deep_json}

    error_cases: list[tuple[int, dict[str, str], bytes, str]] = [
        (404, {}, b"", "MODEL_UNAVAILABLE"),
        (500, {}, b"", "PROVIDER_SERVER_ERROR"),
        (200, {}, b"[]", "INVALID_PROVIDER_JSON"),
        (200, {}, json.dumps(deep_json).encode("utf-8"), "INVALID_PROVIDER_JSON"),
    ]
    for status, headers, body, expected_code in error_cases:
        p_err = GeminiFreeTierProvider(
            config=_enabled_config(),
            credential=GeminiCredential("k"),
            transport=_StubGeminiTransport([(status, headers, body)]),
            clock=lambda: 100.0,
            sleeper=lambda _: None,
        )
        with pytest.raises(InferenceError) as exc_e:
            p_err.generate(
                req.model_copy(update={"budget": InferenceBudget(max_requests=1, max_retries=0)}),
                rendered_prompt=prompt,
                deadline_monotonic=200.0,
            )
        assert exc_e.value.code == expected_code
        assert exc_e.value.requests_used == 1

    # Malformed retry-after falls back to backoff; deadline exceeded stops retries
    sleeps: list[float] = []
    p_retry = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("k"),
        transport=_StubGeminiTransport(
            [(429, {"retry-after": "not-a-number"}, b""), (429, {}, b"")]
        ),
        clock=lambda: 100.0,
        sleeper=sleeps.append,
    )
    with pytest.raises(InferenceError) as exc_dl:
        p_retry.generate(
            req.model_copy(
                update={
                    "budget": InferenceBudget(
                        max_requests=2,
                        max_retries=1,
                        max_total_retry_wait_seconds=1.0,
                    )
                }
            ),
            rendered_prompt=prompt,
            deadline_monotonic=101.5,
        )
    assert exc_dl.value.code == "PROVIDER_RATE_LIMITED"
    assert sleeps == [1.0]

    # Timeout from transport
    class _TimeoutTransport:
        def post_json(self, **kwargs: Any) -> tuple[int, dict[str, str], bytes]:
            del kwargs
            raise InferenceError("Timed out", code="PROVIDER_TIMEOUT")

    p_to = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("k"),
        transport=_TimeoutTransport(),
        clock=lambda: 100.0,
    )
    with pytest.raises(InferenceError) as exc_to:
        p_to.generate(
            req.model_copy(update={"budget": InferenceBudget(max_requests=1, max_retries=0)}),
            rendered_prompt=prompt,
            deadline_monotonic=200.0,
        )
    assert exc_to.value.code == "PROVIDER_TIMEOUT"

    # UrllibGeminiTransport 200 OK, response too large, and URLError
    ut = UrllibGeminiTransport()
    url_ep = "https://generativelanguage.googleapis.com/v1beta/models/x:generateContent"
    ok_resp = MagicMock()
    ok_resp.__enter__.return_value = ok_resp
    ok_resp.status = 200
    ok_resp.headers = {"Content-Type": "application/json"}
    ok_resp.read.return_value = b'{"ok": true}'
    mock_opener = MagicMock()
    mock_opener.open.return_value = ok_resp
    with patch(
        "careeros.intelligence.gemini.urllib.request.build_opener",
        return_value=mock_opener,
    ):
        st_ok, _, body_ok = ut.post_json(
            url=url_ep,
            api_key="k",
            body={},
            timeout_seconds=5.0,
            max_response_bytes=100,
        )
        assert st_ok == 200
        assert body_ok == b'{"ok": true}'

    big_resp = MagicMock()
    big_resp.__enter__.return_value = big_resp
    big_resp.status = 200
    big_resp.headers = {}
    big_resp.read.return_value = b"x" * 101
    mock_opener.open.return_value = big_resp
    with patch(
        "careeros.intelligence.gemini.urllib.request.build_opener",
        return_value=mock_opener,
    ):
        with pytest.raises(InferenceError) as exc_big:
            ut.post_json(
                url=url_ep,
                api_key="k",
                body={},
                timeout_seconds=5.0,
                max_response_bytes=100,
            )
        assert exc_big.value.code == "RESPONSE_TOO_LARGE"

    mock_opener.open.side_effect = urllib.error.URLError("unreachable")
    with patch(
        "careeros.intelligence.gemini.urllib.request.build_opener",
        return_value=mock_opener,
    ):
        with pytest.raises(InferenceError) as exc_net:
            ut.post_json(
                url=url_ep,
                api_key="k",
                body={},
                timeout_seconds=5.0,
                max_response_bytes=100,
            )
        assert exc_net.value.code == "PROVIDER_TRANSPORT_ERROR"

    # Additional Gemini coverage branches (cred repr/str, model_id, _NoRedirectHandler, envelope)
    cred = GeminiCredential("secret-val")
    assert repr(cred) == "GeminiCredential(***)"
    assert str(cred) == "GeminiCredential(***)"
    assert "secret-val" not in repr(cred)

    p_disabled = GeminiFreeTierProvider(config=GeminiFreeTierConfig(), credential=cred)
    assert p_disabled.model_id == "gemini-helium"
    with pytest.raises(InferenceError) as exc_dis:
        p_disabled.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
    assert exc_dis.value.code == "PROVIDER_DISABLED"

    with pytest.raises(InferenceError) as exc_nr:
        _NoRedirectHandler().redirect_request(
            MagicMock(), MagicMock(), 302, "Found", {}, "https://evil.example.com"
        )
    assert exc_nr.value.code == "REDIRECT_REJECTED"

    # Expired deadline before first request
    p_expired = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=cred,
        transport=_StubGeminiTransport([]),
        clock=lambda: 200.0,
    )
    with pytest.raises(InferenceError) as exc_exp:
        p_expired.generate(req, rendered_prompt=prompt, deadline_monotonic=100.0)
    assert exc_exp.value.code == "PROVIDER_TIMEOUT"

    # Malformed outer/inner envelope & non-200 HTTP & non-finite JSON & oversized inner_text
    bad_envelopes: list[tuple[int, dict[str, str], bytes, str]] = [
        (418, {}, b"", "PROVIDER_HTTP_ERROR"),
        (200, {}, b'{"a": NaN}', "INVALID_PROVIDER_JSON"),
        (
            200,
            {},
            json.dumps({"candidates": [{"finishReason": "STOP", "content": "bad"}]}).encode(
                "utf-8"
            ),
            "INVALID_PROVIDER_JSON",
        ),
        (
            200,
            {},
            json.dumps({"candidates": [{"finishReason": "STOP", "content": {"parts": []}}]}).encode(
                "utf-8"
            ),
            "INVALID_PROVIDER_JSON",
        ),
        (
            200,
            {},
            json.dumps(
                {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": 123}]}}]}
            ).encode("utf-8"),
            "INVALID_PROVIDER_JSON",
        ),
        (
            200,
            {},
            json.dumps(
                {
                    "candidates": [
                        {"finishReason": "STOP", "content": {"parts": [{"text": "x" * 300}]}}
                    ]
                }
            ).encode("utf-8"),
            "RESPONSE_TOO_LARGE",
        ),
        (
            200,
            {},
            json.dumps(
                {
                    "candidates": [
                        {"finishReason": "STOP", "content": {"parts": [{"text": "not-json"}]}}
                    ]
                }
            ).encode("utf-8"),
            "INVALID_PROVIDER_JSON",
        ),
        (
            200,
            {},
            _gemini_ok_bytes(
                {"output_schema_version": OUTPUT_SCHEMA_VERSION, "candidates": "not-a-list"}
            ),
            "INVALID_PROVIDER_JSON",
        ),
        (
            200,
            {},
            _gemini_ok_bytes(
                {"output_schema_version": OUTPUT_SCHEMA_VERSION, "candidates": [{"bad": 1}]}
            ),
            "INVALID_PROVIDER_JSON",
        ),
    ]
    tight_req = req.model_copy(
        update={"budget": InferenceBudget(max_requests=1, max_retries=0, max_output_chars=256)}
    )
    for st, hdrs, raw_b, exp_code in bad_envelopes:
        p_bad_env = GeminiFreeTierProvider(
            config=_enabled_config(),
            credential=cred,
            transport=_StubGeminiTransport([(st, hdrs, raw_b)]),
            clock=lambda: 100.0,
        )
        with pytest.raises(InferenceError) as exc_env:
            p_bad_env.generate(tight_req, rendered_prompt=prompt, deadline_monotonic=200.0)
        assert exc_env.value.code == exp_code
        assert exc_env.value.requests_used == 1


def test_gemini_structured_output_schema_matches_models() -> None:
    schema = build_gemini_response_schema()
    raw_json = json.dumps(schema)
    assert "$defs" not in raw_json
    assert "$ref" not in raw_json
    assert "anyOf" not in raw_json

    assert schema["type"] == "OBJECT"
    assert set(schema["required"]) == {"output_schema_version", "candidates", "missing_information"}
    item_schema = schema["properties"]["candidates"]["items"]
    assert item_schema["type"] == "OBJECT"
    assert set(item_schema["properties"]) == set(CandidateAssertion.model_fields)
    assert set(item_schema["required"]) == {
        "assertion_id",
        "kind",
        "fact_type",
        "contribution_scope",
        "text",
        "evidence_ids",
        "technologies",
    }
    for nullable_field in ("subject_id", "factual_value", "target_project_id"):
        assert item_schema["properties"][nullable_field]["nullable"] is True
    assert item_schema["properties"]["contribution_scope"]["enum"] == [
        s.value for s in ContributionScope
    ]


def test_gemini_schema_validation_diagnostics_and_privacy() -> None:
    snap = build_synthetic_disclosable_snapshot()
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    prompt = render_inference_prompt(req)
    secret_key = "AIzaSy_canary_secret_never_leak_12345"
    private_val = "SECRET_PRIVATE_INPUT_VALUE_999"

    cases: list[tuple[bytes, str, str]] = [
        (b"{bad", "INVALID_PROVIDER_JSON", "[OUTER_JSON_INVALID]"),
        (b'{"candidates": ["bad"]}', "INVALID_PROVIDER_JSON", "[CANDIDATE_ENVELOPE_INVALID]"),
        (
            json.dumps({"candidates": [{"finishReason": "STOP", "content": {"parts": []}}]}).encode(
                "utf-8"
            ),
            "INVALID_PROVIDER_JSON",
            "[CONTENT_PARTS_INVALID]",
        ),
        (
            json.dumps(
                {
                    "candidates": [
                        {
                            "finishReason": "STOP",
                            "content": {"parts": [{"text": '{"a":1,"a":2}'}]},
                        }
                    ]
                }
            ).encode("utf-8"),
            "INVALID_PROVIDER_JSON",
            "[INNER_JSON_INVALID]",
        ),
        (
            _gemini_ok_bytes({"output_schema_version": OUTPUT_SCHEMA_VERSION, "candidates": "bad"}),
            "INVALID_PROVIDER_JSON",
            "[CANDIDATES_FIELD_INVALID]",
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
            "[MISSING_INFORMATION_INVALID]",
        ),
        (
            _gemini_ok_bytes(
                {
                    "output_schema_version": OUTPUT_SCHEMA_VERSION,
                    "candidates": [
                        {
                            "kind": "invalid_kind",
                            "fact_type": "project_summary",
                            "contribution_scope": "bad_scope",
                            "text": private_val,
                            "evidence_ids": "not_a_list",
                            "technologies": ["Python"],
                        }
                    ],
                    "missing_information": [],
                }
            ),
            "INVALID_PROVIDER_JSON",
            "[CANDIDATE_MODEL_INVALID]",
        ),
    ]
    for raw_b, exp_code, exp_stage in cases:
        provider = GeminiFreeTierProvider(
            config=_enabled_config(),
            credential=GeminiCredential(secret_key),
            transport=_StubGeminiTransport([(200, {}, raw_b)]),
        )
        with pytest.raises(InferenceError) as exc:
            provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
        assert exc.value.code == exp_code
        assert exp_stage in exc.value.message
        assert secret_key not in exc.value.message
        assert private_val not in exc.value.message


def test_gemini_structured_response_grounding_and_fallback() -> None:
    snap = build_synthetic_disclosable_snapshot()
    inner_mixed = {
        "output_schema_version": OUTPUT_SCHEMA_VERSION,
        "candidates": [
            {
                "assertion_id": "gem_ok",
                "kind": "project_summary",
                "subject_id": "proj_telemetry",
                "fact_type": "project_summary",
                "factual_value": None,
                "contribution_scope": "individual_contribution",
                "text": "Deterministic log aggregation pipeline in Python.",
                "evidence_ids": ["ev_synth_01"],
                "technologies": ["Python"],
                "target_project_id": "proj_telemetry",
            },
            {
                "assertion_id": "gem_bad",
                "kind": "claim",
                "subject_id": "proj_telemetry",
                "fact_type": "general_claim",
                "factual_value": None,
                "contribution_scope": "project_implementation",
                "text": "Scaled to 10M users.",
                "evidence_ids": ["ev_fabricated_999"],
                "technologies": [],
                "target_project_id": "proj_telemetry",
            },
        ],
        "missing_information": ["Impact metrics"],
    }
    p_ok = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("test-key"),
        transport=_StubGeminiTransport([(200, {}, _gemini_ok_bytes(inner_mixed))]),
    )
    res_ok = run_grounded_intelligence(
        snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        primary_provider=p_ok,
    )
    assert res_ok.metadata.provider == ProviderKind.GEMINI_FREE
    assert res_ok.metadata.used_fallback is False
    assert len(res_ok.validated_claims) == 1
    assert res_ok.validated_claims[0].assertion_id == "gem_ok"
    assert len(res_ok.rejected_claims) == 1
    assert res_ok.rejected_claims[0].assertion.assertion_id == "gem_bad"

    p_bad = GeminiFreeTierProvider(
        config=_enabled_config(),
        credential=GeminiCredential("test-key"),
        transport=_StubGeminiTransport([(200, {}, b"{malformed")]),
    )
    res_fb = run_grounded_intelligence(
        snap,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        budget=InferenceBudget(max_requests=1, max_retries=0),
        primary_provider=p_bad,
    )
    assert res_fb.metadata.provider == ProviderKind.DETERMINISTIC
    assert res_fb.metadata.used_fallback is True
    assert "INVALID_PROVIDER_JSON" in res_fb.warnings[0]


def test_gemini_multipart_answer_and_thought_metadata() -> None:
    snap = build_synthetic_disclosable_snapshot()
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    prompt = render_inference_prompt(req)
    inner = json.dumps(
        {
            "output_schema_version": OUTPUT_SCHEMA_VERSION,
            "candidates": [],
            "missing_information": [],
        }
    )

    def wire(parts: list[Any]) -> bytes:
        return json.dumps(
            {"candidates": [{"finishReason": "STOP", "content": {"parts": parts}}]}
        ).encode("utf-8")

    for parts in (
        [{"text": inner[:20]}, {"text": inner[20:]}],
        [{"thought": True, "text": "not answer"}, {"text": inner}],
        [{"thoughtSignature": "opaque"}, {"text": inner, "thoughtSignature": "opaque"}],
    ):
        provider = GeminiFreeTierProvider(
            config=_enabled_config(),
            credential=GeminiCredential("test-key"),
            transport=_StubGeminiTransport([(200, {}, wire(parts))]),
        )
        result = provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
        assert result.candidates == []

    bad_parts: list[list[Any]] = [
        ["not an object"],
        [{"text": inner, "functionCall": {"name": "unexpected"}}],
        [{"text": inner, "thought": "true"}],
        [{"text": inner, "thoughtSignature": 123}],
        [{"text": 123}],
        [{}],
        [{"thought": True, "text": inner}],
        [{"thoughtSignature": "opaque"}],
        [{"text": inner}, {"text": inner}],
    ]
    for parts in bad_parts:
        provider = GeminiFreeTierProvider(
            config=_enabled_config(),
            credential=GeminiCredential("test-key"),
            transport=_StubGeminiTransport([(200, {}, wire(parts))]),
        )
        with pytest.raises(InferenceError) as exc:
            provider.generate(req, rendered_prompt=prompt, deadline_monotonic=9999999999.0)
        assert exc.value.code == "INVALID_PROVIDER_JSON"
        assert exc.value.requests_used == 1
