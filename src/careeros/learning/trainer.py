"""Bounded CPU-only LogisticRegression adapter with isolated worker deadline (`T-504`).

`scikit-learn` is never imported in the parent process; candidate training runs in a
dedicated child process (`careeros.learning.worker`) with wall-clock timeout reaping.
"""

from __future__ import annotations

import json
import math
import os
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime
from typing import Any

from careeros.errors import LearningError
from careeros.learning.models import (
    ARTIFACT_SCHEMA_VERSION,
    EXPECTED_FEATURE_DIM,
    FEATURE_SCHEMA_VERSION,
    CandidateModelArtifact,
    HistoricalFeedbackObservation,
    LearningResourceMetrics,
    TrainingConfig,
)
from careeros.learning.worker import _BLAS_THREAD_ENV

MAX_SERIALIZED_TRAINING_BYTES = 2_000_000


def _terminate_and_reap_process(proc: subprocess.Popen[str]) -> None:
    """Kill and reap a timed-out worker process (including POSIX process group)."""
    if sys.platform != "win32":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
    else:
        proc.kill()
    try:
        proc.communicate(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.wait()


def _run_isolated_worker(payload: str, *, timeout_seconds: float) -> dict[str, Any]:
    """Execute fixed internal ML worker subprocess with true wall-clock deadline."""
    env = {**os.environ, **_BLAS_THREAD_ENV}
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "env": env,
    }
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True

    try:
        proc: subprocess.Popen[str] = subprocess.Popen(
            [sys.executable, "-m", "careeros.learning.worker"],
            **popen_kwargs,
        )
    except OSError as exc:
        raise LearningError("Failed to start isolated ML training worker.") from exc

    try:
        stdout, _stderr = proc.communicate(input=payload, timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _terminate_and_reap_process(proc)
        raise LearningError("Candidate model training exceeded wall-clock deadline.") from None

    if proc.returncode != 0:
        raise LearningError("Isolated ML training worker failed.")

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise LearningError("Isolated ML training worker returned invalid JSON.") from exc
    if not isinstance(parsed, dict):
        raise LearningError("Isolated ML training worker output must be a JSON object.")
    return parsed


def _extract_finite_float_list(raw: object, *, name: str) -> list[float]:
    if not isinstance(raw, list) or len(raw) != EXPECTED_FEATURE_DIM:
        raise LearningError(f"Worker output '{name}' has invalid dimension.")
    out: list[float] = []
    for item in raw:
        val = float(item)
        if not math.isfinite(val):
            raise LearningError(f"Worker output '{name}' contains non-finite value.")
        out.append(val)
    return out


def train_logistic_regression(
    train_obs: list[HistoricalFeedbackObservation],
    *,
    dataset_digest: str,
    model_id: str,
    trained_at: datetime,
    config: TrainingConfig | None = None,
) -> tuple[CandidateModelArtifact, LearningResourceMetrics]:
    """Train CPU-only LogisticRegression in an isolated worker with true deadline."""
    cfg = config or TrainingConfig()
    if len(train_obs) < 4:
        raise LearningError("Insufficient training samples.")
    if len(train_obs) > cfg.max_samples:
        raise LearningError("Training sample count exceeds configured max_samples.")
    labels = [int(o.label) for o in train_obs]
    if set(labels) != {0, 1}:
        raise LearningError("Training data must contain both classes 0 and 1.")

    x_train = [[float(v) for v in o.features] for o in train_obs]
    for row in x_train:
        if len(row) != EXPECTED_FEATURE_DIM or any(
            not math.isfinite(v) or v < 0.0 or v > 100.0 for v in row
        ):
            raise LearningError("Training features contain invalid or non-finite values.")

    payload = json.dumps(
        {"x": x_train, "y": labels, "config": cfg.model_dump(mode="json")},
        separators=(",", ":"),
    )
    dataset_size_bytes = len(payload.encode("utf-8"))
    if dataset_size_bytes > MAX_SERIALIZED_TRAINING_BYTES:
        raise LearningError("Serialized training payload exceeds maximum byte budget.")

    t0 = time.monotonic()
    parsed = _run_isolated_worker(payload, timeout_seconds=cfg.training_timeout_seconds)
    parent_elapsed = max(0.0, time.monotonic() - t0)

    means = _extract_finite_float_list(parsed.get("scaler_means"), name="scaler_means")
    scales = _extract_finite_float_list(parsed.get("scaler_scales"), name="scaler_scales")
    if any(s <= 0.0 for s in scales):
        raise LearningError("Worker output 'scaler_scales' must be strictly positive.")
    coefs = _extract_finite_float_list(parsed.get("coefficients"), name="coefficients")
    raw_intercept = parsed.get("intercept")
    if not isinstance(raw_intercept, (int, float)) or not math.isfinite(float(raw_intercept)):
        raise LearningError("Worker output 'intercept' must be finite.")
    intercept = float(raw_intercept)

    classes_raw = parsed.get("classes")
    if not isinstance(classes_raw, list) or [int(c) for c in classes_raw] != [0, 1]:
        raise LearningError("Unexpected trained class ordering.")
    classes = [0, 1]
    dep_prov = str(parsed.get("dependency_provenance", "scikit-learn==unknown"))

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
        parameter_digest=f"sha256:{'0' * 64}",
        evaluation_metrics=None,
        trained_at=trained_at,
        artifact_digest=f"sha256:{'0' * 64}",
        dependency_provenance=dep_prov,
    )
    param_dig = draft.compute_parameter_digest()
    with_param = draft.model_copy(update={"parameter_digest": param_dig})
    signed = with_param.model_copy(update={"artifact_digest": with_param.compute_expected_digest()})
    if not signed.verify_digest():
        raise LearningError("Trained model artifact failed size or digest validation.")

    raw_rss = parsed.get("process_peak_rss_bytes")
    rss_val = int(raw_rss) if isinstance(raw_rss, int) and raw_rss > 0 else None
    rss_status_raw = str(parsed.get("rss_status", "unavailable"))
    rss_status = (
        "measured" if rss_status_raw == "measured" and rss_val is not None else "unavailable"
    )

    metrics = LearningResourceMetrics(
        cold_import_seconds=round(max(0.0, float(parsed.get("cold_import_seconds", 0.0))), 6),
        training_seconds=round(max(0.0, float(parsed.get("training_seconds", 0.0))), 6),
        total_seconds=round(parent_elapsed, 6),
        python_peak_bytes=max(0, int(parsed.get("python_peak_bytes", 0))),
        process_peak_rss_bytes=rss_val,
        rss_status="measured" if rss_status == "measured" else "unavailable",
        dataset_size_bytes=dataset_size_bytes,
        artifact_size_bytes=len(signed.model_dump_json().encode("utf-8")),
    )
    return signed, metrics


def measure_isolated_training_process(
    train_obs: list[HistoricalFeedbackObservation],
    *,
    timeout_seconds: float = 20.0,
) -> LearningResourceMetrics:
    """Diagnostic wrapper returning resource metrics from an isolated worker run."""
    _, metrics = train_logistic_regression(
        train_obs,
        dataset_digest=f"sha256:{'0' * 64}",
        model_id="mlv_diag_01",
        trained_at=datetime.now(UTC),
        config=TrainingConfig(training_timeout_seconds=timeout_seconds),
    )
    return metrics
