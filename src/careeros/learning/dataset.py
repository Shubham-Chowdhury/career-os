"""Historical feedback capture, label consistency, and dataset builder (`T-504`)."""

from __future__ import annotations

from datetime import datetime

from pydantic import ValidationError

from careeros.errors import LearningError
from careeros.knowledge.entities import FeedbackEvent, ProjectRecord, RepositoryRecord
from careeros.knowledge.enums import PrivacyClassification
from careeros.learning.models import (
    EXPECTED_FEATURE_DIM,
    FIXED_FEATURE_ORDER,
    FeedbackLabelKind,
    HistoricalFeedbackObservation,
    PreferenceDataset,
    RecommendationRecord,
    compute_dataset_digest,
)
from careeros.ranking.models import ProjectScore


def extract_numeric_feature_vector(
    score: ProjectScore,
    *,
    evidence_completeness: float,
) -> list[float]:
    """Extract fixed-order 10-element numeric vector from a validated ProjectScore."""
    expected_dims = list(FIXED_FEATURE_ORDER[:-1])
    dim_scores: dict[str, float] = {}
    for d in score.dimensions:
        name = d.dimension.value
        if name in dim_scores:
            raise LearningError(f"Duplicate scoring dimension '{name}' in ProjectScore.")
        dim_scores[name] = float(d.normalised_score)
    if set(dim_scores.keys()) != set(expected_dims):
        raise LearningError("ProjectScore dimensions do not match FIXED_FEATURE_ORDER.")
    if abs(float(score.evidence_completeness) - float(evidence_completeness)) > 1e-6:
        raise LearningError("Inconsistent evidence_completeness supplied for ProjectScore.")

    vec = [dim_scores[name] for name in expected_dims]
    vec.append(round(float(evidence_completeness) * 100.0, 4))
    if len(vec) != EXPECTED_FEATURE_DIM:
        raise LearningError("Feature vector dimension mismatch.")
    return vec


def build_recommendation_record(
    *,
    recommendation_id: str,
    project: ProjectRecord,
    repositories: list[RepositoryRecord],
    score: ProjectScore,
    recommended_at: datetime,
    snapshot_digest: str,
    policy_digest: str,
    proposal_id: str | None = None,
) -> RecommendationRecord:
    """Capture immutable recommendation-time features before any owner feedback occurs."""
    if score.project_id != project.id:
        raise LearningError("ProjectScore.project_id does not match target ProjectRecord.id.")

    group_keys: list[str] = [project.id]
    if project.group_id:
        group_keys.append(f"group:{project.group_id}")
    repo_by_id = {r.id: r for r in repositories}
    for rid in sorted(set(project.repo_ids)):
        repo = repo_by_id.get(rid)
        if repo is not None and repo.privacy_tier == PrivacyClassification.PUBLIC_APPROVED:
            group_keys.append(f"repo:{repo.github_node_id}")
        else:
            group_keys.append(f"repo_id:{rid}")

    features = extract_numeric_feature_vector(
        score, evidence_completeness=score.evidence_completeness
    )
    return RecommendationRecord(
        recommendation_id=recommendation_id,
        target_project_id=project.id,
        recommended_at=recommended_at,
        snapshot_digest=snapshot_digest,
        policy_digest=policy_digest,
        features=features,
        baseline_score=float(score.total_score),
        group_keys=group_keys,
        evidence_completeness=float(score.evidence_completeness),
        proposal_id=proposal_id,
    )


def join_feedback_to_recommendation(
    *,
    observation_id: str,
    feedback_event: FeedbackEvent,
    recommendation: RecommendationRecord,
    known_project_ids: set[str],
    valid_proposal_project_ids: set[str] | None = None,
) -> tuple[HistoricalFeedbackObservation | None, FeedbackLabelKind]:
    """Join a later FeedbackEvent strictly against an existing immutable RecommendationRecord."""
    label_kind = classify_feedback_label(
        feedback_event,
        known_project_ids=known_project_ids,
        valid_proposal_project_ids=valid_proposal_project_ids,
    )
    if label_kind not in {FeedbackLabelKind.POSITIVE, FeedbackLabelKind.NEGATIVE}:
        return None, label_kind
    if feedback_event.target_id != recommendation.target_project_id:
        return None, FeedbackLabelKind.UNRELATED
    if (
        feedback_event.proposal_id is not None
        and recommendation.proposal_id is not None
        and feedback_event.proposal_id != recommendation.proposal_id
    ):
        return None, FeedbackLabelKind.UNRELATED
    if feedback_event.occurred_at < recommendation.recommended_at:
        raise LearningError("Feedback timestamp precedes recommendation timestamp.")

    label: int = 1 if label_kind == FeedbackLabelKind.POSITIVE else 0
    obs = HistoricalFeedbackObservation(
        observation_id=observation_id,
        recommendation_id=recommendation.recommendation_id,
        feedback_event_id=feedback_event.id,
        target_project_id=recommendation.target_project_id,
        recommended_at=recommendation.recommended_at,
        feedback_occurred_at=feedback_event.occurred_at,
        snapshot_digest=recommendation.snapshot_digest,
        policy_digest=recommendation.policy_digest,
        features=list(recommendation.features),
        baseline_score=float(recommendation.baseline_score),
        label=1 if label == 1 else 0,
        group_keys=list(recommendation.group_keys),
        evidence_completeness=float(recommendation.evidence_completeness),
    )
    return obs, label_kind


def capture_recommendation_observation(
    *,
    observation_id: str,
    feedback_event: FeedbackEvent,
    project: ProjectRecord,
    repositories: list[RepositoryRecord],
    score: ProjectScore,
    recommended_at: datetime,
    snapshot_digest: str,
    policy_digest: str,
    known_project_ids: set[str],
    valid_proposal_project_ids: set[str] | None = None,
    recommendation_id: str | None = None,
    for_production: bool = False,
) -> tuple[HistoricalFeedbackObservation | None, FeedbackLabelKind]:
    """SYNTHETIC / TEST-ONLY helper: build recommendation and join feedback in one call.

    Production ingestion MUST capture RecommendationRecord via build_recommendation_record()
    at recommendation time and later join via join_feedback_to_recommendation().
    """
    if for_production:
        raise LearningError(
            "capture_recommendation_observation() is synthetic/test-only; "
            "production ingestion must join against a previously captured RecommendationRecord."
        )
    rec_id = recommendation_id or f"rec_{observation_id.removeprefix('obs_')}"
    rec = build_recommendation_record(
        recommendation_id=rec_id,
        project=project,
        repositories=repositories,
        score=score,
        recommended_at=recommended_at,
        snapshot_digest=snapshot_digest,
        policy_digest=policy_digest,
    )
    return join_feedback_to_recommendation(
        observation_id=observation_id,
        feedback_event=feedback_event,
        recommendation=rec,
        known_project_ids=known_project_ids,
        valid_proposal_project_ids=valid_proposal_project_ids,
    )


def classify_feedback_label(
    event: FeedbackEvent,
    *,
    known_project_ids: set[str],
    valid_proposal_project_ids: set[str] | None = None,
) -> FeedbackLabelKind:
    """Classify FeedbackEvent strictly; edited/pinned/excluded/unrelated are not binary labels."""
    if event.archived:
        return FeedbackLabelKind.UNRELATED
    if event.target_id not in known_project_ids:
        return FeedbackLabelKind.UNRELATED
    if valid_proposal_project_ids is not None and event.proposal_id is not None:
        if event.target_id not in valid_proposal_project_ids:
            return FeedbackLabelKind.UNRELATED

    if event.action == "approved":
        return FeedbackLabelKind.POSITIVE
    if event.action == "rejected":
        return FeedbackLabelKind.NEGATIVE
    if event.action == "edited":
        return FeedbackLabelKind.NON_TRAINING_EDITED
    if event.action == "pinned":
        return FeedbackLabelKind.CONSTRAINT_PINNED
    if event.action == "excluded":
        return FeedbackLabelKind.CONSTRAINT_EXCLUDED
    return FeedbackLabelKind.UNRELATED


def build_preference_dataset(
    feedback_events: list[FeedbackEvent],
    historical_observations: list[HistoricalFeedbackObservation],
    *,
    known_project_ids: set[str],
    valid_proposal_project_ids: set[str] | None = None,
    max_samples: int = 2_000,
) -> PreferenceDataset:
    """Construct a deterministic, label-consistent, digest-bound PreferenceDataset."""
    obs_by_event_id: dict[str, HistoricalFeedbackObservation] = {}
    seen_obs_ids: dict[str, str] = {}
    for obs in historical_observations:
        prev_ev = seen_obs_ids.get(obs.observation_id)
        if prev_ev is not None and prev_ev != obs.feedback_event_id:
            raise LearningError("Duplicate observation_id reused across distinct feedback events.")
        seen_obs_ids[obs.observation_id] = obs.feedback_event_id

        existing = obs_by_event_id.get(obs.feedback_event_id)
        if existing is not None:
            if existing != obs:
                raise LearningError("Conflicting duplicate historical observation.")
            continue
        obs_by_event_id[obs.feedback_event_id] = obs

    ordered_events = sorted(feedback_events, key=lambda e: (e.occurred_at, e.id))
    seen_event_ids: set[str] = set()
    latest_by_project_day: dict[tuple[str, str], HistoricalFeedbackObservation] = {}
    skipped_count = 0
    skipped_reasons: list[str] = []

    for ev in ordered_events:
        if ev.id in seen_event_ids:
            raise LearningError("Conflicting duplicated feedback_event_id.")
        seen_event_ids.add(ev.id)

        kind = classify_feedback_label(
            ev,
            known_project_ids=known_project_ids,
            valid_proposal_project_ids=valid_proposal_project_ids,
        )
        if kind not in {FeedbackLabelKind.POSITIVE, FeedbackLabelKind.NEGATIVE}:
            skipped_count += 1
            skipped_reasons.append(f"non_training_label:{kind.value}")
            continue

        matched = obs_by_event_id.get(ev.id)
        if matched is None:
            skipped_count += 1
            skipped_reasons.append("missing_historical_observation")
            continue
        if (
            matched.target_project_id != ev.target_id
            or matched.feedback_occurred_at != ev.occurred_at
        ):
            skipped_count += 1
            skipped_reasons.append("mismatched_historical_observation")
            continue

        expected_label = 1 if kind == FeedbackLabelKind.POSITIVE else 0
        if matched.label != expected_label:
            skipped_count += 1
            skipped_reasons.append("contradictory_feedback_label")
            continue

        # Collapse repeated/superseded feedback on same project & UTC date to latest observation
        day_key = (matched.target_project_id, matched.feedback_occurred_at.date().isoformat())
        if day_key in latest_by_project_day:
            skipped_count += 1
            skipped_reasons.append("superseded_same_project_day")
        latest_by_project_day[day_key] = matched

    selected = sorted(
        latest_by_project_day.values(),
        key=lambda o: (o.feedback_occurred_at, o.feedback_event_id),
    )[:max_samples]

    digest = compute_dataset_digest(selected)
    return PreferenceDataset(
        observations=selected,
        skipped_count=skipped_count,
        skipped_reasons=sorted(set(skipped_reasons)),
        dataset_digest=digest,
    )


def revalidate_dataset_boundary(dataset: PreferenceDataset) -> PreferenceDataset:
    """Revalidate PreferenceDataset & nested observations against canonical digest & bounds."""
    try:
        return PreferenceDataset.model_validate(dataset.model_dump(mode="python"))
    except ValidationError as exc:
        raise LearningError(
            "PreferenceDataset failed integrity revalidation at training boundary."
        ) from exc
