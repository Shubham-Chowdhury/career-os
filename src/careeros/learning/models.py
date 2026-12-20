"""Typed contracts for personalized preference learning & model lifecycle (`MOD-04`/`T-504`)."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import Field, StrictFloat, StrictInt, StrictStr, field_validator, model_validator

from careeros.knowledge.entities import ModelVersion, Sha256Digest, StableId
from careeros.models.common import StrictBaseModel, UtcDatetime

FEATURE_SCHEMA_VERSION = "1.0.0"
DATASET_SCHEMA_VERSION = "1.0.0"
ARTIFACT_SCHEMA_VERSION = "1.0.0"

FIXED_FEATURE_ORDER: tuple[str, ...] = (
    "technical_complexity",
    "career_relevance",
    "engineering_quality",
    "usefulness",
    "originality",
    "maturity",
    "individual_contribution",
    "testing_and_deployment",
    "documentation",
    "evidence_completeness_pct",
)
EXPECTED_FEATURE_DIM = len(FIXED_FEATURE_ORDER)
MAX_ARTIFACT_BYTES = 65_536


class FeedbackLabelKind(StrEnum):
    """Explicit classification of owner feedback events for preference learning."""

    POSITIVE = "approved"
    NEGATIVE = "rejected"
    NON_TRAINING_EDITED = "edited"
    CONSTRAINT_PINNED = "pinned"
    CONSTRAINT_EXCLUDED = "excluded"
    UNRELATED = "unrelated"


class HistoricalFeedbackObservation(StrictBaseModel):
    """Immutable historical feature observation captured at recommendation time."""

    observation_id: Annotated[StrictStr, Field(pattern=r"^obs_[a-zA-Z0-9_-]{3,64}$")]
    feedback_event_id: StableId
    target_project_id: StableId
    recommended_at: UtcDatetime
    feedback_occurred_at: UtcDatetime
    snapshot_digest: Sha256Digest
    policy_digest: Sha256Digest
    feature_schema_version: Literal["1.0.0"] = FEATURE_SCHEMA_VERSION
    features: list[StrictFloat] = Field(
        min_length=EXPECTED_FEATURE_DIM, max_length=EXPECTED_FEATURE_DIM
    )
    baseline_score: StrictFloat = Field(ge=0.0, le=100.0)
    label: Literal[0, 1]
    group_keys: list[StrictStr] = Field(min_length=1, max_length=32)
    evidence_completeness: StrictFloat = Field(ge=0.0, le=1.0)

    @field_validator("features")
    @classmethod
    def _validate_finite_features(cls, vals: list[float]) -> list[float]:
        for v in vals:
            if not math.isfinite(v) or v < 0.0 or v > 100.0:
                raise ValueError("All feature values must be finite and in [0.0, 100.0].")
        return [float(v) for v in vals]

    @field_validator("baseline_score", "evidence_completeness")
    @classmethod
    def _validate_finite_scalars(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("Scalar value must be finite.")
        return float(v)

    @model_validator(mode="after")
    def _validate_temporal_order(self) -> HistoricalFeedbackObservation:
        if self.feedback_occurred_at < self.recommended_at:
            raise ValueError("feedback_occurred_at cannot precede recommended_at.")
        return self


class PreferenceDataset(StrictBaseModel):
    """Deterministic, digest-bound internal-only dataset for preference learning."""

    dataset_schema_version: Literal["1.0.0"] = DATASET_SCHEMA_VERSION
    feature_schema_version: Literal["1.0.0"] = FEATURE_SCHEMA_VERSION
    feature_names: tuple[StrictStr, ...] = FIXED_FEATURE_ORDER
    observations: list[HistoricalFeedbackObservation] = Field(default_factory=list, max_length=2000)
    skipped_count: StrictInt = Field(default=0, ge=0)
    skipped_reasons: list[StrictStr] = Field(default_factory=list)
    dataset_digest: Sha256Digest

    @model_validator(mode="after")
    def _validate_digest_and_uniqueness(self) -> PreferenceDataset:
        ids = [o.feedback_event_id for o in self.observations]
        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate feedback_event_id in PreferenceDataset.")
        expected = compute_dataset_digest(
            self.observations,
            dataset_schema_version=self.dataset_schema_version,
            feature_schema_version=self.feature_schema_version,
        )
        if self.dataset_digest != expected:
            raise ValueError("PreferenceDataset digest mismatch.")
        return self


def compute_dataset_digest(
    observations: list[HistoricalFeedbackObservation],
    *,
    dataset_schema_version: str = DATASET_SCHEMA_VERSION,
    feature_schema_version: str = FEATURE_SCHEMA_VERSION,
) -> Sha256Digest:
    """Compute canonical SHA-256 digest of ordered dataset observations."""
    payload = {
        "dataset_schema_version": dataset_schema_version,
        "feature_schema_version": feature_schema_version,
        "feature_names": list(FIXED_FEATURE_ORDER),
        "observations": [obs.model_dump(mode="json") for obs in observations],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class AdequacyPolicy(StrictBaseModel):
    """Conservative minimum sample, group, and split adequacy thresholds."""

    min_samples: StrictInt = Field(default=20, ge=20, le=500)
    min_groups: StrictInt = Field(default=6, ge=2, le=100)
    min_positive: StrictInt = Field(default=5, ge=2, le=200)
    min_negative: StrictInt = Field(default=5, ge=2, le=200)
    min_eval_samples: StrictInt = Field(default=4, ge=2, le=200)
    min_eval_groups: StrictInt = Field(default=2, ge=2, le=50)
    min_eval_positive: StrictInt = Field(default=1, ge=1, le=100)
    min_eval_negative: StrictInt = Field(default=1, ge=1, le=100)


class AdequacyReport(StrictBaseModel):
    """Result of checking minimum sample and group adequacy."""

    adequate: bool
    reason: StrictStr
    sample_count: StrictInt = Field(ge=0)
    group_count: StrictInt = Field(ge=0)
    positive_count: StrictInt = Field(ge=0)
    negative_count: StrictInt = Field(ge=0)


class TrainingConfig(StrictBaseModel):
    """Bounded CPU-only LogisticRegression training configuration."""

    random_state: StrictInt = 42
    max_iter: StrictInt = Field(default=200, ge=50, le=1000)
    c_regularization: StrictFloat = Field(default=1.0, gt=0.0, le=100.0)
    solver: Literal["lbfgs"] = "lbfgs"

    def config_digest(self) -> Sha256Digest:
        encoded = json.dumps(
            self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class EvaluationMetricsReport(StrictBaseModel):
    """Held-out comparative evaluation of candidate model vs deterministic baseline."""

    ndcg_at_4: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    baseline_ndcg_at_4: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    pairwise_accuracy: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    baseline_pairwise_accuracy: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    classification_accuracy: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    group_count: StrictInt = Field(ge=0)
    sample_count: StrictInt = Field(ge=0)
    positive_count: StrictInt = Field(ge=0)
    negative_count: StrictInt = Field(ge=0)
    uncertainty_margin: StrictFloat | None = Field(default=None, ge=0.0, le=1.0)
    metric_status: dict[StrictStr, Literal["measured", "unavailable", "insufficient_support"]]
    improved_over_baseline: bool
    eligible_for_promotion: bool
    notes: list[StrictStr] = Field(default_factory=list)


class CandidateModelArtifact(StrictBaseModel):
    """Non-executable, digest-verified JSON parameter artifact for linear preference inference."""

    model_id: Annotated[StrictStr, Field(pattern=r"^mlv_[a-zA-Z0-9_.-]{3,64}$")]
    algorithm: Literal["logistic_regression_v1"] = "logistic_regression_v1"
    artifact_schema_version: Literal["1.0.0"] = ARTIFACT_SCHEMA_VERSION
    feature_schema_version: Literal["1.0.0"] = FEATURE_SCHEMA_VERSION
    dataset_digest: Sha256Digest
    training_config_digest: Sha256Digest
    feature_names: tuple[StrictStr, ...] = FIXED_FEATURE_ORDER
    scaler_means: list[StrictFloat] = Field(
        min_length=EXPECTED_FEATURE_DIM, max_length=EXPECTED_FEATURE_DIM
    )
    scaler_scales: list[StrictFloat] = Field(
        min_length=EXPECTED_FEATURE_DIM, max_length=EXPECTED_FEATURE_DIM
    )
    coefficients: list[StrictFloat] = Field(
        min_length=EXPECTED_FEATURE_DIM, max_length=EXPECTED_FEATURE_DIM
    )
    intercept: StrictFloat
    classes: list[StrictInt] = Field(min_length=2, max_length=2)
    evaluation_metrics: EvaluationMetricsReport | None = None
    trained_at: datetime
    artifact_digest: Sha256Digest
    dependency_provenance: StrictStr

    @field_validator("scaler_means", "scaler_scales", "coefficients")
    @classmethod
    def _validate_finite_vectors(cls, vals: list[float]) -> list[float]:
        for v in vals:
            if not math.isfinite(v):
                raise ValueError("Artifact parameter vectors must be finite.")
        return [float(v) for v in vals]

    @field_validator("scaler_scales")
    @classmethod
    def _validate_positive_scales(cls, vals: list[float]) -> list[float]:
        for v in vals:
            if v <= 0.0:
                raise ValueError("scaler_scales must be strictly positive.")
        return vals

    @field_validator("intercept")
    @classmethod
    def _validate_intercept(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("intercept must be finite.")
        return float(v)

    @model_validator(mode="after")
    def _validate_classes_and_size(self) -> CandidateModelArtifact:
        if self.classes != [0, 1]:
            raise ValueError("classes must be exactly [0, 1].")
        if self.feature_names != FIXED_FEATURE_ORDER:
            raise ValueError("feature_names must match FIXED_FEATURE_ORDER.")
        return self

    def compute_expected_digest(self) -> Sha256Digest:
        """Compute canonical SHA-256 digest excluding `artifact_digest` and `evaluation_metrics`."""
        payload = self.model_dump(mode="json")
        payload.pop("artifact_digest", None)
        payload.pop("evaluation_metrics", None)
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"

    def verify_digest(self) -> bool:
        """Verify artifact integrity and serialized size bound."""
        raw = self.model_dump_json()
        if len(raw.encode("utf-8")) > MAX_ARTIFACT_BYTES:
            return False
        return self.artifact_digest == self.compute_expected_digest()

    def predict_probability(self, features: list[float]) -> float:
        """Pure-Python deterministic logistic inference from validated JSON parameters."""
        if len(features) != EXPECTED_FEATURE_DIM:
            raise ValueError("Feature vector dimension mismatch.")
        z = self.intercept
        for x, mean, scale, coef in zip(
            features, self.scaler_means, self.scaler_scales, self.coefficients, strict=True
        ):
            if not math.isfinite(x):
                raise ValueError("Inference feature must be finite.")
            z += coef * ((x - mean) / scale)
        if z >= 0:
            return 1.0 / (1.0 + math.exp(-z))
        exp_z = math.exp(z)
        return exp_z / (1.0 + exp_z)


class ModelLifecycleRecord(StrictBaseModel):
    """Auditable lifecycle state wrapping `ModelVersion` and exact artifact digest."""

    model_version: ModelVersion
    artifact_digest: Sha256Digest
    approval_id: StableId | None = None
    status: Literal["candidate", "promoted", "rolled_back"]
    evaluation_passed: bool


class AdvisoryPreferencePrediction(StrictBaseModel):
    """Advisory-only owner preference estimate (never overrides facts or privacy)."""

    project_id: StableId
    preference_probability: StrictFloat = Field(ge=0.0, le=1.0)
    advisory_only: Literal[True] = True
    model_id: StrictStr


class LearningPipelineResult(StrictBaseModel):
    """Complete result of preference learning pipeline or insufficient-data fallback."""

    status: Literal["candidate_trained", "insufficient_data", "training_failed"]
    used_deterministic_fallback: bool
    reason: StrictStr
    adequacy: AdequacyReport
    candidate_artifact: CandidateModelArtifact | None = None
    evaluation: EvaluationMetricsReport | None = None
    advisory_predictions: list[AdvisoryPreferencePrediction] = Field(default_factory=list)
    runtime_seconds: StrictFloat = Field(default=0.0, ge=0.0)
