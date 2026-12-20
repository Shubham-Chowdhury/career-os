"""Orchestration service, advisory inference, and synthetic demo (`T-504`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

from careeros.errors import LearningError
from careeros.knowledge.entities import FeedbackEvent, ProjectRecord, RepositoryRecord
from careeros.knowledge.enums import PrivacyClassification, ProvenanceSource
from careeros.learning.dataset import (
    build_preference_dataset,
    capture_recommendation_observation,
    revalidate_dataset_boundary,
)
from careeros.learning.evaluation import evaluate_candidate_against_baseline
from careeros.learning.models import (
    AdequacyPolicy,
    AdequacyReport,
    AdvisoryPreferencePrediction,
    CandidateModelArtifact,
    HistoricalFeedbackObservation,
    LearningPipelineResult,
    PreferenceDataset,
    TrainingConfig,
)
from careeros.learning.registry import create_candidate_lifecycle_record
from careeros.learning.splitting import chronological_group_split
from careeros.learning.trainer import train_logistic_regression
from careeros.ranking.models import (
    DEFAULT_SCORING_WEIGHTS,
    DimensionAssessment,
    EvidenceConfidence,
    ProjectScore,
)


def predict_advisory_preferences(
    artifact: CandidateModelArtifact,
    observations: list[HistoricalFeedbackObservation],
) -> list[AdvisoryPreferencePrediction]:
    """Produce advisory-only preference probabilities without mutating facts or weights."""
    if not artifact.verify_digest():
        raise LearningError("Cannot run advisory inference with invalid artifact.")
    preds: list[AdvisoryPreferencePrediction] = []
    for obs in observations:
        prob = artifact.predict_probability(obs.features)
        preds.append(
            AdvisoryPreferencePrediction(
                project_id=obs.target_project_id,
                preference_probability=round(prob, 6),
                model_id=artifact.model_id,
            )
        )
    return preds


def run_preference_learning_pipeline(
    dataset: PreferenceDataset,
    *,
    model_id: str,
    trained_at: datetime,
    adequacy_policy: AdequacyPolicy | None = None,
    training_config: TrainingConfig | None = None,
) -> LearningPipelineResult:
    """Run bounded CPU preference learning with cold-start and leakage protections."""
    validated_dataset = revalidate_dataset_boundary(dataset)
    pol = adequacy_policy or AdequacyPolicy()
    if len(validated_dataset.observations) < pol.min_samples:
        pos = sum(1 for o in validated_dataset.observations if o.label == 1)
        neg = sum(1 for o in validated_dataset.observations if o.label == 0)
        n_obs = len(validated_dataset.observations)
        return LearningPipelineResult(
            status="insufficient_data",
            used_deterministic_fallback=True,
            reason=f"insufficient_samples:{n_obs}<{pol.min_samples}",
            adequacy=AdequacyReport(
                adequate=False,
                reason=f"insufficient_samples:{n_obs}<{pol.min_samples}",
                sample_count=n_obs,
                group_count=len({o.target_project_id for o in validated_dataset.observations}),
                positive_count=pos,
                negative_count=neg,
            ),
        )

    split = chronological_group_split(validated_dataset.observations, policy=pol)
    if not split.adequate:
        return LearningPipelineResult(
            status="insufficient_data",
            used_deterministic_fallback=True,
            reason=split.reason,
            adequacy=split.adequacy,
        )

    try:
        artifact, res_metrics = train_logistic_regression(
            split.train,
            dataset_digest=validated_dataset.dataset_digest,
            model_id=model_id,
            trained_at=trained_at,
            config=training_config,
        )
        evaluation = evaluate_candidate_against_baseline(artifact, split.eval_obs)
        with_eval = artifact.model_copy(update={"evaluation_metrics": evaluation})
        signed_with_eval = with_eval.model_copy(
            update={"artifact_digest": with_eval.compute_expected_digest()}
        )
        advisory = predict_advisory_preferences(signed_with_eval, split.eval_obs)
    except LearningError as exc:
        return LearningPipelineResult(
            status="training_failed",
            used_deterministic_fallback=True,
            reason=exc.message,
            adequacy=split.adequacy,
        )

    final_metrics = res_metrics.model_copy(
        update={
            "artifact_size_bytes": len(signed_with_eval.model_dump_json().encode("utf-8")),
        }
    )
    return LearningPipelineResult(
        status="candidate_trained",
        used_deterministic_fallback=False,
        reason="candidate_trained_awaiting_owner_approval",
        adequacy=split.adequacy,
        candidate_artifact=signed_with_eval,
        evaluation=evaluation,
        advisory_predictions=advisory,
        runtime_seconds=final_metrics.total_seconds,
        resource_metrics=final_metrics,
    )


def _synth_score(pid: str, vals: list[int]) -> ProjectScore:
    dims = []
    total_bp = 0
    for (dim, w), val in zip(DEFAULT_SCORING_WEIGHTS.items(), vals, strict=True):
        bp = val * w
        total_bp += bp
        dims.append(
            DimensionAssessment(
                dimension=dim,
                normalised_score=val,
                weight=w,
                weighted_contribution_bp=bp,
                weighted_contribution=bp / 100.0,
                confidence=EvidenceConfidence.VERIFIED,
                reason_code="SYNTH_DEMO",
            )
        )
    return ProjectScore(
        project_id=pid,
        total_score_bp=total_bp,
        total_score=total_bp / 100.0,
        career_relevance_score=vals[1],
        dimensions=dims,
        evidence_completeness=1.0,
    )


def run_synthetic_learning_demo() -> dict[str, object]:
    """Run offline synthetic cold-start fallback + candidate training & evaluation demo."""
    base_ts = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    snap_dig = f"sha256:{hashlib.sha256(b'synth_snap').hexdigest()}"
    pol_dig = f"sha256:{hashlib.sha256(b'synth_pol').hexdigest()}"

    events: list[FeedbackEvent] = []
    observations: list[HistoricalFeedbackObservation] = []
    known_ids: set[str] = set()

    for idx in range(24):
        pid = f"proj_ldemo{idx:02d}"
        rid = f"repo_ldemo{idx:02d}"
        known_ids.add(pid)
        is_pos = idx % 2 == 0
        # Give positive examples strong career_relevance & documentation signals
        vals = (
            [80, 95, 75, 70, 90, 70, 80, 100, 95]
            if is_pos
            else [50, 20, 60, 50, 60, 50, 40, 50, 20]
        )
        rec_ts = base_ts + timedelta(hours=idx * 6)
        fb_ts = rec_ts + timedelta(hours=1)
        proj = ProjectRecord(
            id=pid,
            title=f"Synthetic Demo Project {idx}",
            repo_ids=[rid],
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=rec_ts,
            updated_at=rec_ts,
        )
        repo = RepositoryRecord(
            id=rid,
            github_node_id=f"R_kgDOLearn{idx:02d}",
            name=rid,
            visibility="public",
            default_branch="main",
            last_commit_sha="a" * 40,
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=rec_ts,
            updated_at=rec_ts,
        )
        ev = FeedbackEvent(
            id=f"fb_ldemo{idx:02d}",
            target_id=pid,
            action="approved" if is_pos else "rejected",
            occurred_at=fb_ts,
            privacy_tier=PrivacyClassification.PRIVATE,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=fb_ts,
            updated_at=fb_ts,
        )
        obs, _ = capture_recommendation_observation(
            observation_id=f"obs_ldemo{idx:02d}",
            feedback_event=ev,
            project=proj,
            repositories=[repo],
            score=_synth_score(pid, vals),
            recommended_at=rec_ts,
            snapshot_digest=snap_dig,
            policy_digest=pol_dig,
            known_project_ids=known_ids,
        )
        events.append(ev)
        if obs is not None:
            observations.append(obs)

    # 1. Cold-start (< 20 samples) -> deterministic fallback
    cold_ds = build_preference_dataset(events[:8], observations[:8], known_project_ids=known_ids)
    cold_res = run_preference_learning_pipeline(
        cold_ds, model_id="mlv_demo_cold", trained_at=base_ts + timedelta(days=10)
    )

    # 2. Full synthetic dataset (24 samples) -> candidate trained, blocked from auto-promotion
    full_ds = build_preference_dataset(events, observations, known_project_ids=known_ids)
    full_res = run_preference_learning_pipeline(
        full_ds, model_id="mlv_demo_v1", trained_at=base_ts + timedelta(days=10)
    )
    lifecycle_status = "none"
    if full_res.candidate_artifact is not None and full_res.evaluation is not None:
        rec = create_candidate_lifecycle_record(
            full_res.candidate_artifact,
            full_res.evaluation,
            created_at=base_ts + timedelta(days=10),
        )
        lifecycle_status = rec.status

    return {
        "status": "ok",
        "synthetic_demo": True,
        "cold_start_status": cold_res.status,
        "cold_start_fallback": cold_res.used_deterministic_fallback,
        "trained_status": full_res.status,
        "lifecycle_status": lifecycle_status,
        "auto_promoted": False,
        "advisory_predictions_count": len(full_res.advisory_predictions),
        "evaluation": (
            full_res.evaluation.model_dump(mode="json") if full_res.evaluation is not None else None
        ),
        "runtime_seconds": full_res.runtime_seconds,
    }
