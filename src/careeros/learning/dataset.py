"""Historical feedback capture, label semantics, and dataset builder (`T-504`)."""

from __future__ import annotations

from datetime import datetime

from careeros.errors import LearningError
from careeros.knowledge.entities import FeedbackEvent, ProjectRecord, RepositoryRecord
from careeros.knowledge.enums import PrivacyClassification
from careeros.learning.models import (
    EXPECTED_FEATURE_DIM,
    FIXED_FEATURE_ORDER,
    FeedbackLabelKind,
    HistoricalFeedbackObservation,
    PreferenceDataset,
    compute_dataset_digest,
)
from careeros.ranking.models import ProjectScore


def extract_numeric_feature_vector(
    score: ProjectScore,
    *,
    evidence_completeness: float,
) -> list[float]:
    """Extract fixed-order 10-element numeric vector from a deterministic ProjectScore."""
    dim_scores = {d.dimension.value: float(d.normalised_score) for d in score.dimensions}
    vec = [dim_scores[name] for name in FIXED_FEATURE_ORDER[:-1]]
    vec.append(round(float(evidence_completeness) * 100.0, 4))
    if len(vec) != EXPECTED_FEATURE_DIM:
        raise LearningError("Feature vector dimension mismatch.")
    return vec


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
) -> tuple[HistoricalFeedbackObservation | None, FeedbackLabelKind]:
    """Join a FeedbackEvent to historical recommendation-time features safely."""
    label_kind = classify_feedback_label(
        feedback_event,
        known_project_ids=known_project_ids,
        valid_proposal_project_ids=valid_proposal_project_ids,
    )
    if label_kind not in {FeedbackLabelKind.POSITIVE, FeedbackLabelKind.NEGATIVE}:
        return None, label_kind
    if feedback_event.target_id != project.id:
        return None, FeedbackLabelKind.UNRELATED
    if feedback_event.occurred_at < recommended_at:
        raise LearningError("Feedback timestamp precedes recommendation timestamp.")

    label: int = 1 if label_kind == FeedbackLabelKind.POSITIVE else 0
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
    obs = HistoricalFeedbackObservation(
        observation_id=observation_id,
        feedback_event_id=feedback_event.id,
        target_project_id=project.id,
        recommended_at=recommended_at,
        feedback_occurred_at=feedback_event.occurred_at,
        snapshot_digest=snapshot_digest,
        policy_digest=policy_digest,
        features=features,
        baseline_score=float(score.total_score),
        label=1 if label == 1 else 0,
        group_keys=group_keys,
        evidence_completeness=float(score.evidence_completeness),
    )
    return obs, label_kind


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
    max_samples: int = 2_000,
) -> PreferenceDataset:
    """Construct a deterministic, deduplicated, digest-bound PreferenceDataset."""
    obs_by_event_id: dict[str, HistoricalFeedbackObservation] = {}
    for obs in historical_observations:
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

        kind = classify_feedback_label(ev, known_project_ids=known_project_ids)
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
