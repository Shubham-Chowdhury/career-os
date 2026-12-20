"""Personalized preference learning & model lifecycle (`T-504`)."""

from careeros.learning.dataset import (
    build_preference_dataset,
    capture_recommendation_observation,
    classify_feedback_label,
    extract_numeric_feature_vector,
)
from careeros.learning.evaluation import evaluate_candidate_against_baseline
from careeros.learning.models import (
    ARTIFACT_SCHEMA_VERSION,
    DATASET_SCHEMA_VERSION,
    EXPECTED_FEATURE_DIM,
    FEATURE_SCHEMA_VERSION,
    FIXED_FEATURE_ORDER,
    AdequacyPolicy,
    AdequacyReport,
    AdvisoryPreferencePrediction,
    CandidateModelArtifact,
    EvaluationMetricsReport,
    FeedbackLabelKind,
    HistoricalFeedbackObservation,
    LearningPipelineResult,
    ModelLifecycleRecord,
    PreferenceDataset,
    TrainingConfig,
    compute_dataset_digest,
)
from careeros.learning.registry import (
    create_candidate_lifecycle_record,
    promote_candidate,
    rollback_model,
)
from careeros.learning.service import (
    predict_advisory_preferences,
    run_preference_learning_pipeline,
    run_synthetic_learning_demo,
)
from careeros.learning.splitting import (
    SplitResult,
    chronological_group_split,
    compute_connected_groups,
    evaluate_adequacy,
)
from careeros.learning.trainer import train_logistic_regression

__all__ = [
    "ARTIFACT_SCHEMA_VERSION",
    "AdequacyPolicy",
    "AdequacyReport",
    "AdvisoryPreferencePrediction",
    "CandidateModelArtifact",
    "DATASET_SCHEMA_VERSION",
    "EXPECTED_FEATURE_DIM",
    "EvaluationMetricsReport",
    "FEATURE_SCHEMA_VERSION",
    "FIXED_FEATURE_ORDER",
    "FeedbackLabelKind",
    "HistoricalFeedbackObservation",
    "LearningPipelineResult",
    "ModelLifecycleRecord",
    "PreferenceDataset",
    "SplitResult",
    "TrainingConfig",
    "build_preference_dataset",
    "capture_recommendation_observation",
    "chronological_group_split",
    "classify_feedback_label",
    "compute_connected_groups",
    "compute_dataset_digest",
    "create_candidate_lifecycle_record",
    "evaluate_adequacy",
    "evaluate_candidate_against_baseline",
    "extract_numeric_feature_vector",
    "predict_advisory_preferences",
    "promote_candidate",
    "rollback_model",
    "run_preference_learning_pipeline",
    "run_synthetic_learning_demo",
    "train_logistic_regression",
]
