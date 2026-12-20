"""Tests for CPU LogisticRegression training, artifact parity, lifecycle & metrics (F-J, N)."""

from __future__ import annotations

import tracemalloc
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from careeros.errors import LearningError
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import PrivacyClassification, ProvenanceSource, PublicationDestination
from careeros.learning.evaluation import evaluate_candidate_against_baseline
from careeros.learning.models import (
    CandidateModelArtifact,
    HistoricalFeedbackObservation,
    PreferenceDataset,
    TrainingConfig,
    compute_dataset_digest,
)
from careeros.learning.registry import (
    create_candidate_lifecycle_record,
    promote_candidate,
    rollback_model,
)
from careeros.learning.service import run_preference_learning_pipeline


def _build_corpus(n: int = 24) -> list[HistoricalFeedbackObservation]:
    base_ts = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    out: list[HistoricalFeedbackObservation] = []
    for idx in range(n):
        is_pos = idx % 2 == 0
        feats = [85.0 if is_pos else 25.0] * 10
        # Deliberately invert baseline_score on positive vs negative so candidate improves
        base_score = 30.0 if is_pos else 80.0
        ts = base_ts + timedelta(hours=idx * 4)
        out.append(
            HistoricalFeedbackObservation(
                observation_id=f"obs_tr{idx:03d}",
                feedback_event_id=f"fb_tr{idx:03d}",
                target_project_id=f"proj_tr{idx:03d}",
                recommended_at=ts,
                feedback_occurred_at=ts + timedelta(minutes=20),
                snapshot_digest=f"sha256:{'a' * 64}",
                policy_digest=f"sha256:{'b' * 64}",
                features=feats,
                baseline_score=base_score,
                label=1 if is_pos else 0,
                group_keys=[f"proj_tr{idx:03d}"],
                evidence_completeness=1.0,
            )
        )
    return out


def test_group_f_g_h_i_j_n_cpu_training_parity_promotion_and_rollback() -> None:
    obs = _build_corpus(24)
    ds = PreferenceDataset(observations=obs, dataset_digest=compute_dataset_digest(obs))
    trained_at = datetime(2026, 12, 10, 0, 0, 0, tzinfo=UTC)

    tracemalloc.start()
    res = run_preference_learning_pipeline(
        ds,
        model_id="mlv_test_01",
        trained_at=trained_at,
        training_config=TrainingConfig(random_state=42, max_iter=200),
    )
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert res.status == "candidate_trained"
    assert res.used_deterministic_fallback is False
    assert res.runtime_seconds < 10.0
    assert peak_bytes < 100 * 1024 * 1024
    assert res.candidate_artifact is not None
    assert res.evaluation is not None
    assert res.evaluation.improved_over_baseline is True
    assert res.evaluation.eligible_for_promotion is True
    assert res.evaluation.metric_status["ndcg_at_4"] == "measured"
    assert res.evaluation.metric_status["pairwise_accuracy"] == "measured"

    art = res.candidate_artifact
    assert art.verify_digest() is True
    # Pure-Python inference parity with sklearn predict_proba
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler

    x_train = [o.features for o in obs[:18]]
    y_train = [o.label for o in obs[:18]]
    sc = StandardScaler()
    xs = sc.fit_transform(x_train)
    clf = LogisticRegression(random_state=42, max_iter=200).fit(xs, y_train)
    sk_prob = float(clf.predict_proba(sc.transform([obs[20].features]))[0][1])
    py_prob = art.predict_probability(obs[20].features)
    assert abs(sk_prob - py_prob) < 1e-6

    # Group J: Tampered artifact rejected
    tampered = art.model_copy(update={"intercept": art.intercept + 0.5})
    assert tampered.verify_digest() is False
    with pytest.raises(LearningError):
        evaluate_candidate_against_baseline(tampered, obs[18:])

    with pytest.raises(ValidationError):
        CandidateModelArtifact.model_validate(
            {**art.model_dump(mode="json"), "scaler_scales": [0.0] * 10}
        )

    # Group I: Candidate -> Promoted -> Rolled Back lifecycle
    rec = create_candidate_lifecycle_record(art, res.evaluation, created_at=trained_at)
    assert rec.status == "candidate"

    # Approval for wrong digest fails
    bad_appr = ApprovalRecord(
        id="appr_ml001",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id=art.model_id,
        target_digest=f"sha256:{'0' * 64}",
        decision="approved",
        approved_at=trained_at,
        approver="owner",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=trained_at,
        updated_at=trained_at,
    )
    with pytest.raises(LearningError):
        promote_candidate(rec, art, bad_appr, updated_at=trained_at)

    # Failed evaluation cannot be promoted even with valid approval
    good_appr = bad_appr.model_copy(update={"target_digest": art.artifact_digest})
    failed_rec = rec.model_copy(update={"evaluation_passed": False})
    with pytest.raises(LearningError):
        promote_candidate(failed_rec, art, good_appr, updated_at=trained_at)

    # Valid approval promotes; rollback restores deterministic baseline
    promoted = promote_candidate(rec, art, good_appr, updated_at=trained_at)
    assert promoted.status == "promoted"
    assert promoted.model_version.status == "promoted"
    assert promoted.approval_id == good_appr.id

    rolled = rollback_model(promoted, updated_at=trained_at + timedelta(hours=1))
    assert rolled.status == "rolled_back"
    assert rolled.model_version.status == "rolled_back"
    with pytest.raises(LearningError):
        rollback_model(rolled, updated_at=trained_at + timedelta(hours=2))

    # Group H: Insufficient support when eval set has single class
    single_class_rep = evaluate_candidate_against_baseline(art, [obs[0], obs[2]])
    assert single_class_rep.metric_status["ndcg_at_4"] == "insufficient_support"
    assert single_class_rep.eligible_for_promotion is False

    # Trainer & registry error-guard branches
    from careeros.learning.trainer import train_logistic_regression

    with pytest.raises(LearningError):
        train_logistic_regression(
            obs[:2],
            dataset_digest=ds.dataset_digest,
            model_id="mlv_tiny",
            trained_at=trained_at,
        )
    with pytest.raises(LearningError):
        train_logistic_regression(
            [o for o in obs if o.label == 1][:6],
            dataset_digest=ds.dataset_digest,
            model_id="mlv_onecls",
            trained_at=trained_at,
        )

    for bad_rec, bad_art, bad_ap in [
        (rec, tampered, good_appr),
        (rec.model_copy(update={"artifact_digest": f"sha256:{'0' * 64}"}), art, good_appr),
        (promoted, art, good_appr),
        (
            rec,
            art.model_copy(
                update={
                    "evaluation_metrics": res.evaluation.model_copy(
                        update={"eligible_for_promotion": False}
                    )
                }
            ),
            good_appr,
        ),
        (rec, art, None),
        (rec, art, good_appr.model_copy(update={"archived": True})),
        (rec, art, good_appr.model_copy(update={"privacy_tier": PrivacyClassification.PRIVATE})),
        (rec, art, good_appr.model_copy(update={"decision": "rejected"})),
    ]:
        with pytest.raises(LearningError):
            promote_candidate(bad_rec, bad_art, bad_ap, updated_at=trained_at)
