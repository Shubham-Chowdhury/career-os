"""Tests for historical feedback, dataset hashing, leakage splitting & adequacy (A-E)."""

from __future__ import annotations

import hashlib
import sys
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from careeros.errors import LearningError
from careeros.knowledge.entities import FeedbackEvent, ProjectRecord, RepositoryRecord
from careeros.knowledge.enums import PrivacyClassification, ProvenanceSource
from careeros.learning.dataset import (
    build_preference_dataset,
    capture_recommendation_observation,
    classify_feedback_label,
)
from careeros.learning.models import (
    AdequacyPolicy,
    FeedbackLabelKind,
    HistoricalFeedbackObservation,
    PreferenceDataset,
    compute_dataset_digest,
)
from careeros.learning.service import run_preference_learning_pipeline
from careeros.learning.splitting import chronological_group_split, compute_connected_groups
from careeros.ranking.models import (
    DEFAULT_SCORING_WEIGHTS,
    DimensionAssessment,
    EvidenceConfidence,
    ProjectScore,
)


def _score(pid: str, val: int = 70) -> ProjectScore:
    dims = [
        DimensionAssessment(
            dimension=d,
            normalised_score=val,
            weight=w,
            weighted_contribution_bp=val * w,
            weighted_contribution=(val * w) / 100.0,
            confidence=EvidenceConfidence.VERIFIED,
            reason_code="TEST",
        )
        for d, w in DEFAULT_SCORING_WEIGHTS.items()
    ]
    return ProjectScore(
        project_id=pid,
        total_score_bp=val * 100,
        total_score=float(val),
        career_relevance_score=val,
        dimensions=dims,
        evidence_completeness=1.0,
    )


def _obs(
    idx: int,
    *,
    pid: str | None = None,
    group_keys: list[str] | None = None,
    label: int = 1,
    hours_offset: int = 0,
) -> HistoricalFeedbackObservation:
    ts = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC) + timedelta(hours=hours_offset)
    proj_id = pid or f"proj_ds{idx:03d}"
    return HistoricalFeedbackObservation(
        observation_id=f"obs_ds{idx:03d}",
        feedback_event_id=f"fb_ds{idx:03d}",
        target_project_id=proj_id,
        recommended_at=ts,
        feedback_occurred_at=ts + timedelta(minutes=30),
        snapshot_digest=f"sha256:{'a' * 64}",
        policy_digest=f"sha256:{'b' * 64}",
        features=[80.0 if label == 1 else 30.0] * 10,
        baseline_score=50.0,
        label=1 if label == 1 else 0,
        group_keys=group_keys or [proj_id],
        evidence_completeness=1.0,
    )


def test_group_a_b_c_feedback_semantics_dataset_hashing_and_validation() -> None:
    ts = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    known = {"proj_ds001"}
    ev_app = FeedbackEvent(
        id="fb_app001",
        target_id="proj_ds001",
        action="approved",
        occurred_at=ts + timedelta(hours=1),
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    ev_edit = ev_app.model_copy(update={"id": "fb_edt001", "action": "edited"})
    ev_pin = ev_app.model_copy(update={"id": "fb_pin001", "action": "pinned"})
    ev_excl = ev_app.model_copy(update={"id": "fb_exc001", "action": "excluded"})
    ev_cert = ev_app.model_copy(update={"id": "fb_crt001", "target_id": "cert_other01"})

    assert classify_feedback_label(ev_app, known_project_ids=known) == FeedbackLabelKind.POSITIVE
    assert (
        classify_feedback_label(ev_edit, known_project_ids=known)
        == FeedbackLabelKind.NON_TRAINING_EDITED
    )
    assert (
        classify_feedback_label(ev_pin, known_project_ids=known)
        == FeedbackLabelKind.CONSTRAINT_PINNED
    )
    assert (
        classify_feedback_label(ev_excl, known_project_ids=known)
        == FeedbackLabelKind.CONSTRAINT_EXCLUDED
    )
    assert classify_feedback_label(ev_cert, known_project_ids=known) == FeedbackLabelKind.UNRELATED

    proj = ProjectRecord(
        id="proj_ds001",
        title="Dataset Project",
        repo_ids=["repo_ds001"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    repo = RepositoryRecord(
        id="repo_ds001",
        github_node_id="R_kgDODs001",
        name="ds-repo",
        visibility="public",
        default_branch="main",
        last_commit_sha="a" * 40,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    snap_dig = f"sha256:{hashlib.sha256(b's').hexdigest()}"
    pol_dig = f"sha256:{hashlib.sha256(b'p').hexdigest()}"
    obs_ok, kind = capture_recommendation_observation(
        observation_id="obs_app001",
        feedback_event=ev_app,
        project=proj,
        repositories=[repo],
        score=_score("proj_ds001"),
        recommended_at=ts,
        snapshot_digest=snap_dig,
        policy_digest=pol_dig,
        known_project_ids=known,
    )
    assert obs_ok is not None and kind == FeedbackLabelKind.POSITIVE

    # Timestamp ordering violation raises LearningError
    with pytest.raises(LearningError):
        capture_recommendation_observation(
            observation_id="obs_badt01",
            feedback_event=ev_app,
            project=proj,
            repositories=[repo],
            score=_score("proj_ds001"),
            recommended_at=ts + timedelta(hours=5),
            snapshot_digest=snap_dig,
            policy_digest=pol_dig,
            known_project_ids=known,
        )

    # Non-finite features rejected
    with pytest.raises(ValidationError):
        HistoricalFeedbackObservation(
            observation_id="obs_nan001",
            feedback_event_id="fb_nan001",
            target_project_id="proj_ds001",
            recommended_at=ts,
            feedback_occurred_at=ts,
            snapshot_digest=snap_dig,
            policy_digest=pol_dig,
            features=[float("nan")] * 10,
            baseline_score=50.0,
            label=1,
            group_keys=["proj_ds001"],
            evidence_completeness=1.0,
        )

    # Duplicate conflicting event ID raises LearningError; missing/edited skipped cleanly
    ev_missing = ev_app.model_copy(update={"id": "fb_miss01"})
    ds = build_preference_dataset(
        [ev_app, ev_edit, ev_pin, ev_excl, ev_cert, ev_missing],
        [obs_ok],
        known_project_ids=known,
    )
    assert len(ds.observations) == 1
    assert ds.skipped_count == 5
    assert ds.dataset_digest == compute_dataset_digest(ds.observations)

    with pytest.raises(LearningError):
        build_preference_dataset([ev_app, ev_app], [obs_ok], known_project_ids=known)

    with pytest.raises(ValidationError):
        PreferenceDataset(
            observations=[obs_ok],
            dataset_digest=f"sha256:{'0' * 64}",
        )

    # Archived event, proposal-project mismatch, non-public repo group_key,
    # conflicting obs, mismatched obs, and same-day supersession
    ev_arch = ev_app.model_copy(update={"id": "fb_arch01", "archived": True})
    assert classify_feedback_label(ev_arch, known_project_ids=known) == FeedbackLabelKind.UNRELATED
    ev_prop = ev_app.model_copy(update={"id": "fb_prop01", "proposal_id": "prop_001"})
    assert (
        classify_feedback_label(
            ev_prop, known_project_ids=known, valid_proposal_project_ids={"proj_other"}
        )
        == FeedbackLabelKind.UNRELATED
    )
    proj_other = proj.model_copy(update={"id": "proj_other"})
    none_obs, _ = capture_recommendation_observation(
        observation_id="obs_none01",
        feedback_event=ev_app,
        project=proj_other,
        repositories=[repo],
        score=_score("proj_other"),
        recommended_at=ts,
        snapshot_digest=snap_dig,
        policy_digest=pol_dig,
        known_project_ids=known,
    )
    assert none_obs is None

    priv_repo = repo.model_copy(update={"privacy_tier": PrivacyClassification.PRIVATE})
    obs_priv_repo, _ = capture_recommendation_observation(
        observation_id="obs_pr001",
        feedback_event=ev_app,
        project=proj,
        repositories=[priv_repo],
        score=_score("proj_ds001"),
        recommended_at=ts,
        snapshot_digest=snap_dig,
        policy_digest=pol_dig,
        known_project_ids=known,
    )
    assert obs_priv_repo is not None and "repo_id:repo_ds001" in obs_priv_repo.group_keys

    with pytest.raises(LearningError):
        build_preference_dataset(
            [ev_app],
            [obs_ok, obs_ok.model_copy(update={"baseline_score": 10.0})],
            known_project_ids=known,
        )

    ev_same_day = ev_app.model_copy(
        update={"id": "fb_day002", "occurred_at": ts + timedelta(hours=2)}
    )
    obs_same_day = obs_ok.model_copy(
        update={
            "observation_id": "obs_day002",
            "feedback_event_id": "fb_day002",
            "feedback_occurred_at": ts + timedelta(hours=2),
        }
    )
    obs_mismatch = obs_ok.model_copy(
        update={
            "observation_id": "obs_mis001",
            "feedback_event_id": "fb_mis001",
            "target_project_id": "proj_other",
        }
    )
    ev_mis = ev_app.model_copy(update={"id": "fb_mis001"})
    ds_dedup = build_preference_dataset(
        [ev_app, ev_same_day, ev_mis],
        [obs_ok, obs_same_day, obs_mismatch],
        known_project_ids=known,
    )
    assert len(ds_dedup.observations) == 1
    assert "superseded_same_project_day" in ds_dedup.skipped_reasons
    assert "mismatched_historical_observation" in ds_dedup.skipped_reasons

    # FIX-005 / FIX-006: contradictory label, duplicate obs_id, wrong score.project_id, dup dims
    obs_wrong_lbl = obs_ok.model_copy(update={"label": 0})
    ds_contra = build_preference_dataset([ev_app], [obs_wrong_lbl], known_project_ids=known)
    assert ds_contra.observations == []
    assert "contradictory_feedback_label" in ds_contra.skipped_reasons

    obs_reuse_id = obs_ok.model_copy(update={"feedback_event_id": "fb_other99"})
    with pytest.raises(LearningError):
        build_preference_dataset([ev_app], [obs_ok, obs_reuse_id], known_project_ids=known)

    with pytest.raises(LearningError):
        capture_recommendation_observation(
            observation_id="obs_badp01",
            feedback_event=ev_app,
            project=proj,
            repositories=[repo],
            score=_score("proj_wrong99"),
            recommended_at=ts,
            snapshot_digest=snap_dig,
            policy_digest=pol_dig,
            known_project_ids=known,
        )

    from careeros.learning.dataset import extract_numeric_feature_vector

    bad_sc = _score("proj_ds001")
    with pytest.raises(LearningError):
        extract_numeric_feature_vector(bad_sc, evidence_completeness=0.5)
    dup_dims_sc = bad_sc.model_copy(
        update={"dimensions": [bad_sc.dimensions[0], *bad_sc.dimensions[:-1]]}
    )
    with pytest.raises(LearningError):
        extract_numeric_feature_vector(dup_dims_sc, evidence_completeness=1.0)

    # Splitting adequacy branches: insufficient_groups & insufficient_class_balance
    few_groups = [
        _obs(i, group_keys=[f"g_{i % 3}"], label=i % 2, hours_offset=i) for i in range(20)
    ]
    res_fg = chronological_group_split(few_groups, policy=AdequacyPolicy())
    assert res_fg.adequate is False and "insufficient_groups" in res_fg.reason

    all_pos = [_obs(i, label=1, hours_offset=i) for i in range(20)]
    res_ap = chronological_group_split(all_pos, policy=AdequacyPolicy())
    assert res_ap.adequate is False and res_ap.reason == "insufficient_class_balance"


def test_group_d_e_leakage_safe_splitting_and_cold_start_no_sklearn_import() -> None:
    # Cold start (< 20) returns insufficient_data without importing sklearn
    cold_obs = [_obs(i, label=i % 2, hours_offset=i) for i in range(10)]
    cold_ds = PreferenceDataset(
        observations=cold_obs,
        dataset_digest=compute_dataset_digest(cold_obs),
    )
    had_sklearn = "sklearn" in sys.modules
    res_cold = run_preference_learning_pipeline(
        cold_ds,
        model_id="mlv_cold01",
        trained_at=datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC),
    )
    assert res_cold.status == "insufficient_data"
    assert res_cold.used_deterministic_fallback is True
    if not had_sklearn:
        assert "sklearn" not in sys.modules

    # Transitive connected group straddling temporal cutoff is purged, zero overlap!
    obs_list = [_obs(i, label=i % 2, hours_offset=i * 2) for i in range(24)]
    # Link proj_ds005 (early) <-> repo:shared <-> proj_ds020 (late) via shared group_key
    obs_list[5] = obs_list[5].model_copy(update={"group_keys": ["proj_ds005", "repo:shared"]})
    obs_list[20] = obs_list[20].model_copy(
        update={"group_keys": ["proj_ds020", "repo:shared", "group:dup"]}
    )
    obs_list[21] = obs_list[21].model_copy(update={"group_keys": ["proj_ds021", "group:dup"]})

    split = chronological_group_split(obs_list, policy=AdequacyPolicy())
    assert split.adequate is True
    assert split.purged_count >= 3
    groups = compute_connected_groups(obs_list)
    train_groups = {groups[o.observation_id] for o in split.train}
    eval_groups = {groups[o.observation_id] for o in split.eval_obs}
    assert train_groups.isdisjoint(eval_groups)
    assert max(o.feedback_occurred_at for o in split.train) < min(
        o.feedback_occurred_at for o in split.eval_obs
    )

    # Impossible split (all share one connected group) -> adequate=False
    one_group = [_obs(i, group_keys=["shared_all"], label=i % 2, hours_offset=i) for i in range(24)]
    bad_split = chronological_group_split(one_group, policy=AdequacyPolicy())
    assert bad_split.adequate is False

    # Deterministic split reproduction
    split_again = chronological_group_split(obs_list, policy=AdequacyPolicy())
    assert [o.observation_id for o in split.train] == [o.observation_id for o in split_again.train]
    assert [o.observation_id for o in split.eval_obs] == [
        o.observation_id for o in split_again.eval_obs
    ]


def test_splitting_alternative_cutoff_and_impossible_class_balance() -> None:
    # Scenario A: Alternative cutoff recovery when default 75/25 eval has single class
    alt_obs = [_obs(i, label=(i % 2 if i < 18 else 1), hours_offset=i * 2) for i in range(24)]
    alt_split = chronological_group_split(alt_obs, policy=AdequacyPolicy())
    assert alt_split.adequate is True
    alt_groups = compute_connected_groups(alt_obs)
    t_groups = {alt_groups[o.observation_id] for o in alt_split.train}
    e_groups = {alt_groups[o.observation_id] for o in alt_split.eval_obs}
    assert t_groups.isdisjoint(e_groups)
    assert max(o.feedback_occurred_at for o in alt_split.train) < min(
        o.feedback_occurred_at for o in alt_split.eval_obs
    )
    assert sum(1 for o in alt_split.train if o.label == 1) >= 2
    assert sum(1 for o in alt_split.train if o.label == 0) >= 2
    assert sum(1 for o in alt_split.eval_obs if o.label == 1) >= 1
    assert sum(1 for o in alt_split.eval_obs if o.label == 0) >= 1
    alt_split_again = chronological_group_split(alt_obs, policy=AdequacyPolicy())
    assert [o.observation_id for o in alt_split.train] == [
        o.observation_id for o in alt_split_again.train
    ]
    assert [o.observation_id for o in alt_split.eval_obs] == [
        o.observation_id for o in alt_split_again.eval_obs
    ]

    # Scenario B: Genuinely impossible evaluation class balance (first 5 negative, rest positive)
    imp_obs = [_obs(i, label=(0 if i < 5 else 1), hours_offset=i * 2) for i in range(24)]
    imp_split = chronological_group_split(imp_obs, policy=AdequacyPolicy())
    assert imp_split.adequacy.adequate is True
    assert imp_split.adequate is False
    assert imp_split.reason == "impossible_leakage_safe_split"
    assert imp_split.train == []
    assert imp_split.eval_obs == []


def test_training_boundary_mutation_and_recommendation_provenance() -> None:
    # Training boundary integrity: nested-list mutation and stale dataset_digest rejected
    mut_obs = [_obs(i, label=i % 2, hours_offset=i * 2) for i in range(20)]
    mut_ds = PreferenceDataset(
        observations=mut_obs,
        dataset_digest=compute_dataset_digest(mut_obs),
    )
    mut_ds.observations[0].features[0] = 99.0
    with pytest.raises(LearningError, match="revalidation"):
        run_preference_learning_pipeline(
            mut_ds,
            model_id="mlv_mut01",
            trained_at=datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC),
        )

    stale_ds = mut_ds.model_copy(update={"dataset_digest": f"sha256:{'f' * 64}"})
    with pytest.raises(LearningError, match="revalidation"):
        run_preference_learning_pipeline(
            stale_ds,
            model_id="mlv_stale01",
            trained_at=datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC),
        )

    # Provenance & duplicate-event guards
    from careeros.learning.dataset import (
        build_recommendation_record,
        capture_recommendation_observation,
        join_feedback_to_recommendation,
    )

    ts0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
    proj0 = ProjectRecord(
        id="proj_prov01",
        title="Prov Project",
        repo_ids=["repo_prov01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts0,
        updated_at=ts0,
    )
    repo0 = RepositoryRecord(
        id="repo_prov01",
        github_node_id="R_prov01",
        name="prov-repo",
        visibility="public",
        default_branch="main",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts0,
        updated_at=ts0,
    )
    rec0 = build_recommendation_record(
        recommendation_id="rec_prov01",
        project=proj0,
        repositories=[repo0],
        score=_score("proj_prov01"),
        recommended_at=ts0,
        snapshot_digest=f"sha256:{'a' * 64}",
        policy_digest=f"sha256:{'b' * 64}",
        proposal_id="prop_001",
    )
    ev_bad_prop = FeedbackEvent(
        id="fb_prop01",
        proposal_id="prop_other",
        target_id="proj_prov01",
        action="approved",
        occurred_at=ts0 + timedelta(minutes=5),
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts0,
        updated_at=ts0,
    )
    joined_bad, kind_bad = join_feedback_to_recommendation(
        observation_id="obs_prop01",
        feedback_event=ev_bad_prop,
        recommendation=rec0,
        known_project_ids={"proj_prov01"},
    )
    assert joined_bad is None and kind_bad == FeedbackLabelKind.UNRELATED

    with pytest.raises(LearningError):
        capture_recommendation_observation(
            observation_id="obs_prod01",
            feedback_event=ev_bad_prop,
            project=proj0,
            repositories=[repo0],
            score=_score("proj_prov01"),
            recommended_at=ts0,
            snapshot_digest=f"sha256:{'a' * 64}",
            policy_digest=f"sha256:{'b' * 64}",
            known_project_ids={"proj_prov01"},
            for_production=True,
        )

    dup_a = _obs(0, label=1, hours_offset=0)
    dup_b = dup_a.model_copy(update={"baseline_score": 12.0})
    with pytest.raises(LearningError):
        build_preference_dataset([], [dup_a, dup_b], known_project_ids={"proj_ds000"})
