"""Bounded CPU-only LogisticRegression adapter (`T-504`).

Note: `scikit-learn` is imported lazily inside `train_logistic_regression()` so
ordinary deterministic ranking and `< 20` cold-start fallbacks never load ML libraries.
"""

from __future__ import annotations

import importlib.metadata
import time
from datetime import datetime
from typing import Any

from careeros.errors import LearningError
from careeros.learning.models import (
    ARTIFACT_SCHEMA_VERSION,
    FEATURE_SCHEMA_VERSION,
    CandidateModelArtifact,
    HistoricalFeedbackObservation,
    TrainingConfig,
)


def _fit_sklearn_logistic(
    x_train: list[list[float]],
    y_train: list[int],
    config: TrainingConfig,
) -> tuple[list[float], list[float], list[float], float, list[int], str]:
    """Narrowly isolate third-party scikit-learn types behind strict Python primitives."""
    try:
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:
        raise LearningError("Optional ML training dependency is unavailable.") from exc

    scaler: Any = StandardScaler()
    x_scaled: Any = scaler.fit_transform(x_train)

    clf: Any = LogisticRegression(
        C=config.c_regularization,
        solver=config.solver,
        max_iter=config.max_iter,
        random_state=config.random_state,
    )
    clf.fit(x_scaled, y_train)

    means = [float(v) for v in scaler.mean_.tolist()]
    scales = [float(v) if float(v) > 0.0 else 1.0 for v in scaler.scale_.tolist()]
    coefs = [float(v) for v in clf.coef_[0].tolist()]
    intercept = float(clf.intercept_[0])
    classes = [int(c) for c in clf.classes_.tolist()]
    try:
        sk_ver = importlib.metadata.version("scikit-learn")
    except importlib.metadata.PackageNotFoundError:
        sk_ver = "unknown"
    return means, scales, coefs, intercept, classes, f"scikit-learn=={sk_ver}"


def train_logistic_regression(
    train_obs: list[HistoricalFeedbackObservation],
    *,
    dataset_digest: str,
    model_id: str,
    trained_at: datetime,
    config: TrainingConfig | None = None,
) -> tuple[CandidateModelArtifact, float]:
    """Train CPU-only LogisticRegression on training split and return JSON artifact."""
    cfg = config or TrainingConfig()
    if len(train_obs) < 4:
        raise LearningError("Insufficient training samples.")
    labels = [int(o.label) for o in train_obs]
    if set(labels) != {0, 1}:
        raise LearningError("Training data must contain both classes 0 and 1.")

    x_train = [[float(v) for v in o.features] for o in train_obs]
    t0 = time.monotonic()
    try:
        means, scales, coefs, intercept, classes, dep_prov = _fit_sklearn_logistic(
            x_train, labels, cfg
        )
    except LearningError:
        raise
    except Exception:
        raise LearningError("Candidate model training failed.") from None
    elapsed = max(0.0, time.monotonic() - t0)

    if classes != [0, 1]:
        raise LearningError("Unexpected trained class ordering.")

    draft = CandidateModelArtifact(
        model_id=model_id,
        artifact_schema_version=ARTIFACT_SCHEMA_VERSION,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        dataset_digest=dataset_digest,
        training_config_digest=cfg.config_digest(),
        scaler_means=means,
        scaler_scales=scales,
        coefficients=coefs,
        intercept=intercept,
        classes=classes,
        evaluation_metrics=None,
        trained_at=trained_at,
        artifact_digest=f"sha256:{'0' * 64}",
        dependency_provenance=dep_prov,
    )
    signed = draft.model_copy(update={"artifact_digest": draft.compute_expected_digest()})
    if not signed.verify_digest():
        raise LearningError("Trained model artifact failed size or digest validation.")
    return signed, elapsed
