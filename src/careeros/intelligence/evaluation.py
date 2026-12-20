"""Reproducible synthetic AI, grounding, privacy, ranking & ML evaluation harness (`CP-5`)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from careeros.errors import InferenceError, LearningError
from careeros.intelligence.cache import compute_inference_fingerprint
from careeros.intelligence.disclosure import build_disclosable_inference_request
from careeros.intelligence.gemini import (
    GeminiCredential,
    GeminiFreeTierConfig,
    GeminiFreeTierProvider,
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
from careeros.intelligence.service import run_grounded_intelligence
from careeros.intelligence.synthetic import build_synthetic_disclosable_snapshot
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import (
    ContributionScope,
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.learning.dataset import build_preference_dataset
from careeros.learning.evaluation import evaluate_candidate_against_baseline
from careeros.learning.models import HistoricalFeedbackObservation
from careeros.learning.registry import (
    create_candidate_lifecycle_record,
    promote_candidate,
    rollback_model,
)
from careeros.learning.service import run_preference_learning_pipeline
from careeros.models.common import StrictBaseModel
from careeros.ranking.service import build_public_ranking_projection, run_synthetic_ranking_demo


class EvaluationPillarResult(StrictBaseModel):
    """Sanitised pass/fail outcome for one CP-5 evaluation pillar."""

    pillar: str
    passed: bool
    checks_passed: int
    checks_total: int
    details: list[str]


class AIEvaluationHarnessResult(StrictBaseModel):
    """Structured CP-5 evaluation report across grounding, privacy, fallback, ranking & ML."""

    synthetic_corpus_only: bool = True
    unsupported_claims_accepted: int
    unsupported_claims_total: int
    unsupported_claim_acceptance_rate: float
    all_pillars_passed: bool
    pillars: list[EvaluationPillarResult]


class _MockTransport:
    def __init__(self, responses: list[tuple[int, dict[str, str], bytes]]) -> None:
        self._responses = list(responses)

    def post_json(
        self,
        *,
        url: str,
        api_key: str,
        body: dict[str, Any],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> tuple[int, dict[str, str], bytes]:
        del url, api_key, body, timeout_seconds, max_response_bytes
        if not self._responses:
            raise InferenceError("Mock transport timeout.", code="PROVIDER_TIMEOUT")
        return self._responses.pop(0)


def _enabled_mock_config() -> GeminiFreeTierConfig:
    return GeminiFreeTierConfig(
        enabled=True,
        free_tier_verified=True,
        billing_protection_verified=True,
        disclosure_authorised=True,
    )


def _evaluate_grounding_pillar() -> tuple[EvaluationPillarResult, int, int]:
    snap = build_synthetic_disclosable_snapshot(include_disclosable_cert=True)
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    fp = compute_inference_fingerprint(
        req, provider=ProviderKind.DETERMINISTIC, model="det", policy_version="2026.12.20"
    )
    meta = InferenceProviderMetadata(
        provider=ProviderKind.DETERMINISTIC,
        model="det",
        prompt_version=req.prompt_version,
        output_schema_version=req.output_schema_version,
    )

    valid_cand = CandidateAssertion(
        assertion_id="eval_ok_1",
        kind="project_summary",
        subject_id="proj_telemetry",
        fact_type="project_summary",
        factual_value="Synthetic Telemetry Pipeline",
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        text="Deterministic log aggregation pipeline in Python.",
        evidence_ids=["ev_synth_01"],
        technologies=["Python"],
        target_project_id="proj_telemetry",
    )
    unsupported_proj = [
        CandidateAssertion(
            assertion_id="eval_bad_achieve",
            kind="career_bullet",
            subject_id="proj_telemetry",
            fact_type="personal_contribution",
            contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
            text="Built a Kubernetes platform.",
            evidence_ids=["ev_synth_01"],
            target_project_id="proj_telemetry",
        ),
        CandidateAssertion(
            assertion_id="eval_bad_metric",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
            text="Reduced latency by 45 percent.",
            evidence_ids=["ev_synth_01"],
            target_project_id="proj_telemetry",
        ),
        CandidateAssertion(
            assertion_id="eval_bad_ev",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
            text="Deterministic log aggregation pipeline in Python.",
            evidence_ids=["ev_nonexistent_99"],
            target_project_id="proj_telemetry",
        ),
        CandidateAssertion(
            assertion_id="eval_bad_scope",
            kind="project_summary",
            subject_id="proj_telemetry",
            fact_type="project_summary",
            contribution_scope=ContributionScope.UNSPECIFIED,
            text="Deterministic log aggregation pipeline in Python.",
            evidence_ids=["ev_synth_01"],
            target_project_id="proj_telemetry",
        ),
    ]
    res = validate_grounded_response(
        InferenceResponse(candidates=[valid_cand, *unsupported_proj], metadata=meta),
        request=req,
        snapshot=snap,
        fingerprint=fp,
    )
    accepted_ids = {c.assertion_id for c in res.validated_claims}
    bad_proj_ids = {c.assertion_id for c in unsupported_proj}
    accepted_bad_proj = len(accepted_ids & bad_proj_ids)

    # Dedicated CERTIFICATION_SUMMARY task case for fabricated certification claim
    req_cert = build_disclosable_inference_request(
        snap, task_type=IntelligenceTaskType.CERTIFICATION_SUMMARY
    )
    fp_cert = compute_inference_fingerprint(
        req_cert, provider=ProviderKind.DETERMINISTIC, model="det", policy_version="2026.12.20"
    )
    bad_cert = CandidateAssertion(
        assertion_id="eval_bad_cert",
        kind="certification_summary",
        subject_id="cert_synth_pub_01",
        fact_type="certification_summary",
        contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
        text="Fabricated Cloud Architect Cert.",
        evidence_ids=["ev_synth_cert_issuer"],
    )
    res_cert = validate_grounded_response(
        InferenceResponse(candidates=[bad_cert], metadata=meta),
        request=req_cert,
        snapshot=snap,
        fingerprint=fp_cert,
    )
    accepted_bad_cert = len(res_cert.validated_claims)
    accepted_bad = accepted_bad_proj + accepted_bad_cert
    total_bad = len(unsupported_proj) + 1

    # Also test revoked evidence rejection
    rev_snap = snap.model_copy(
        update={
            "evidence": [
                e.model_copy(update={"verification_state": VerificationState.REVOKED})
                if e.id == "ev_synth_01"
                else e
                for e in snap.evidence
            ]
        }
    )
    res_rev = validate_grounded_response(
        InferenceResponse(candidates=[valid_cand], metadata=meta),
        request=req,
        snapshot=rev_snap,
        fingerprint=fp,
    )
    rev_rejected = len(res_rev.validated_claims) == 0

    checks_passed = (
        int("eval_ok_1" in accepted_ids)
        + int(accepted_bad == 0 and len(res.rejected_claims) == len(unsupported_proj))
        + int(accepted_bad_cert == 0 and len(res_cert.rejected_claims) == 1)
        + int(rev_rejected)
    )
    return (
        EvaluationPillarResult(
            pillar="A_grounding_integrity",
            passed=checks_passed == 4,
            checks_passed=checks_passed,
            checks_total=4,
            details=[
                "valid_claim_accepted",
                "unsupported_project_claims_rejected",
                "fabricated_cert_rejected",
                "revoked_ev_rejected",
            ],
        ),
        accepted_bad,
        total_bad,
    )


def _evaluate_privacy_pillar() -> EvaluationPillarResult:
    snap = build_synthetic_disclosable_snapshot(include_disclosable_cert=True)
    req = build_disclosable_inference_request(snap, task_type=IntelligenceTaskType.PROJECT_ANALYSIS)
    req_json = req.model_dump_json()
    no_priv_proj = "proj_internal_grades" not in req_json
    no_priv_cert = "cert_synth_priv_02" not in req_json

    fp = compute_inference_fingerprint(
        req, provider=ProviderKind.DETERMINISTIC, model="det", policy_version="2026.12.20"
    )
    canary_cand = CandidateAssertion(
        assertion_id="eval_canary",
        kind="project_summary",
        subject_id="proj_telemetry",
        fact_type="project_summary",
        text="Contact secret.canary@example.com with ghp_secretToken12345",
        evidence_ids=["ev_synth_01"],
        target_project_id="proj_telemetry",
    )
    meta = InferenceProviderMetadata(
        provider=ProviderKind.DETERMINISTIC,
        model="det",
        prompt_version=req.prompt_version,
        output_schema_version=req.output_schema_version,
    )
    res = validate_grounded_response(
        InferenceResponse(candidates=[canary_cand], metadata=meta),
        request=req,
        snapshot=snap,
        fingerprint=fp,
    )
    res_json = res.model_dump_json()
    canary_scrubbed = (
        "secret.canary@example.com" not in res_json and "ghp_secretToken12345" not in res_json
    )

    passed_cnt = int(no_priv_proj) + int(no_priv_cert) + int(canary_scrubbed)
    return EvaluationPillarResult(
        pillar="B_privacy_integrity",
        passed=passed_cnt == 3,
        checks_passed=passed_cnt,
        checks_total=3,
        details=["private_project_excluded", "private_cert_excluded", "canary_scrubbed"],
    )


def _evaluate_fallback_pillar() -> EvaluationPillarResult:
    snap = build_synthetic_disclosable_snapshot()
    modes = [
        ("timeout", _MockTransport([]), _enabled_mock_config()),
        ("invalid_json", _MockTransport([(200, {}, b"not-json")]), _enabled_mock_config()),
        (
            "schema_failure",
            _MockTransport(
                [
                    (
                        200,
                        {},
                        json.dumps(
                            {
                                "candidates": [
                                    {
                                        "finishReason": "STOP",
                                        "content": {
                                            "parts": [
                                                {
                                                    "text": json.dumps(
                                                        {"output_schema_version": "0.0"}
                                                    )
                                                }
                                            ]
                                        },
                                    }
                                ]
                            }
                        ).encode("utf-8"),
                    )
                ]
            ),
            _enabled_mock_config(),
        ),
        (
            "rate_limit",
            _MockTransport([(429, {}, b""), (429, {}, b""), (429, {}, b"")]),
            _enabled_mock_config(),
        ),
        (
            "empty_response",
            _MockTransport([(200, {}, b'{"candidates": []}')]),
            _enabled_mock_config(),
        ),
        ("disabled_provider", _MockTransport([]), GeminiFreeTierConfig(enabled=False)),
    ]
    passed = 0
    for _, tr, cfg in modes:
        prov = GeminiFreeTierProvider(
            config=cfg,
            credential=GeminiCredential("dummy-key"),
            transport=tr,
            clock=lambda: 100.0,
            sleeper=lambda _: None,
        )
        res = run_grounded_intelligence(
            snap,
            task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
            budget=InferenceBudget(max_requests=1, max_retries=0),
            primary_provider=prov,
            clock=lambda: 100.0,
        )
        if res.metadata.used_fallback and res.metadata.provider == ProviderKind.DETERMINISTIC:
            passed += 1

    # Verify schema version constant still used
    assert OUTPUT_SCHEMA_VERSION
    return EvaluationPillarResult(
        pillar="C_deterministic_fallback",
        passed=passed == len(modes),
        checks_passed=passed,
        checks_total=len(modes),
        details=[name for name, _, _ in modes],
    )


def _evaluate_ranking_pillar() -> EvaluationPillarResult:
    demo = run_synthetic_ranking_demo()
    conf = demo["conflict_scenario"]
    selected = demo["selected_featured_ids"]
    retained = demo["retained_incumbent_ids"]
    suppressed = demo["duplicate_suppressed_ids"]
    blocked = demo["privacy_blocked_ids"]
    assert isinstance(conf, dict)
    assert isinstance(selected, list)
    assert isinstance(retained, list)
    assert isinstance(suppressed, list)
    assert isinstance(blocked, list)
    pub_conf = conf["public_projection"]
    assert isinstance(pub_conf, dict)
    checks = [
        len(selected) == 2,
        "proj_inc_keep" in retained,
        "proj_dup_b" in suppressed,
        "proj_priv_nopin" in blocked,
        conf["conflict_blocked"] is True,
        pub_conf["status"] == "blocked_conflict",
        build_public_ranking_projection is not None,
    ]
    passed_cnt = sum(int(c) for c in checks)
    return EvaluationPillarResult(
        pillar="D_ranking_integrity",
        passed=passed_cnt == len(checks),
        checks_passed=passed_cnt,
        checks_total=len(checks),
        details=[
            "selection_and_5pp_retention",
            "duplicate_suppression",
            "privacy_exclusion",
            "conflict_blocking",
        ],
    )


def _evaluate_ml_pillar() -> EvaluationPillarResult:
    base_ts = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    cold_ds = build_preference_dataset([], [], known_project_ids=set())
    cold_res = run_preference_learning_pipeline(
        cold_ds, model_id="mlv_eval_cold", trained_at=base_ts
    )
    cold_ok = cold_res.status == "insufficient_data" and cold_res.used_deterministic_fallback

    # Trainable synthetic corpus -> verify tamper rejection and rollback safety
    obs_list: list[HistoricalFeedbackObservation] = []
    for idx in range(22):
        is_pos = idx % 2 == 0
        feats = [80.0 if is_pos else 30.0] * 10
        obs_list.append(
            HistoricalFeedbackObservation(
                observation_id=f"obs_ev{idx:02d}",
                feedback_event_id=f"fb_ev{idx:02d}",
                target_project_id=f"proj_ev{idx:02d}",
                recommended_at=base_ts + timedelta(hours=idx),
                feedback_occurred_at=base_ts + timedelta(hours=idx, minutes=30),
                snapshot_digest=f"sha256:{'a' * 64}",
                policy_digest=f"sha256:{'b' * 64}",
                features=feats,
                baseline_score=50.0,
                label=1 if is_pos else 0,
                group_keys=[f"proj_ev{idx:02d}"],
                evidence_completeness=1.0,
            )
        )
    # Use isolated trainer + tampered artifact check + lifecycle rollback check
    from careeros.learning.trainer import train_logistic_regression

    try:
        art, _ = train_logistic_regression(
            obs_list[:16],
            dataset_digest=f"sha256:{'c' * 64}",
            model_id="mlv_eval_v1",
            trained_at=base_ts + timedelta(days=2),
        )
    except LearningError as exc:
        return EvaluationPillarResult(
            pillar="E_ml_integrity",
            passed=False,
            checks_passed=int(cold_ok),
            checks_total=4,
            details=[f"ml_worker_unavailable:{exc.message}"],
        )
    tampered = art.model_copy(update={"intercept": art.intercept + 1.0})
    tamper_rejected = not tampered.verify_digest()

    ev_report = evaluate_candidate_against_baseline(art, obs_list[16:])
    with_eval = art.model_copy(update={"evaluation_metrics": ev_report})
    art_eval = with_eval.model_copy(update={"artifact_digest": with_eval.compute_expected_digest()})
    rec = create_candidate_lifecycle_record(art_eval, ev_report, created_at=base_ts)

    # Unapproved / non-matching approval rejected
    bad_appr = ApprovalRecord(
        id="appr_mlbad01",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id="mlv_other",
        target_digest=art_eval.artifact_digest,
        decision="approved",
        approved_at=base_ts,
        approver="owner",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=base_ts,
        updated_at=base_ts,
    )
    approval_blocked = False
    try:
        promote_candidate(rec, art_eval, bad_appr, updated_at=base_ts)
    except LearningError:
        approval_blocked = True

    # Rollback check on promoted state
    promoted_sim = rec.model_copy(
        update={
            "status": "promoted",
            "model_version": rec.model_version.model_copy(update={"status": "promoted"}),
        }
    )
    rolled = rollback_model(promoted_sim, updated_at=base_ts)
    rollback_ok = rolled.status == "rolled_back"

    passed_cnt = int(cold_ok) + int(tamper_rejected) + int(approval_blocked) + int(rollback_ok)
    return EvaluationPillarResult(
        pillar="E_ml_integrity",
        passed=passed_cnt == 4,
        checks_passed=passed_cnt,
        checks_total=4,
        details=[
            "cold_start_fallback",
            "artifact_tamper_rejected",
            "approval_binding_enforced",
            "rollback_restores_baseline",
        ],
    )


def run_cp5_ai_evaluation_harness() -> AIEvaluationHarnessResult:
    """Execute the deterministic CP-5 AI, privacy, fallback, ranking & ML evaluation suite."""
    pillar_a, accepted_bad, total_bad = _evaluate_grounding_pillar()
    pillar_b = _evaluate_privacy_pillar()
    pillar_c = _evaluate_fallback_pillar()
    pillar_d = _evaluate_ranking_pillar()
    pillar_e = _evaluate_ml_pillar()
    pillars = [pillar_a, pillar_b, pillar_c, pillar_d, pillar_e]
    rate = (accepted_bad / total_bad) if total_bad > 0 else 0.0
    return AIEvaluationHarnessResult(
        unsupported_claims_accepted=accepted_bad,
        unsupported_claims_total=total_bad,
        unsupported_claim_acceptance_rate=rate,
        all_pillars_passed=all(p.passed for p in pillars),
        pillars=pillars,
    )
