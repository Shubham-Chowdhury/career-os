"""Bounded CPU-only LogisticRegression adapter with resource & deadline controls (`T-504`).

Note: `scikit-learn` is imported lazily inside `_fit_sklearn_logistic()` so
ordinary deterministic ranking and `< 20` cold-start fallbacks never load ML libraries.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import subprocess
import sys
import time
import tracemalloc
import warnings
from datetime import datetime
from typing import Any

from careeros.errors import LearningError
from careeros.learning.models import (
    ARTIFACT_SCHEMA_VERSION,
    FEATURE_SCHEMA_VERSION,
    CandidateModelArtifact,
    HistoricalFeedbackObservation,
    LearningResourceMetrics,
    TrainingConfig,
)

_BLAS_THREAD_ENV: dict[str, str] = {
    "OMP_NUM_THREADS": "1",
    "OPENBLAS_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "NUMEXPR_NUM_THREADS": "1",
}


def _apply_single_thread_blas_env() -> None:
    for key, val in _BLAS_THREAD_ENV.items():
        os.environ.setdefault(key, val)


def _fit_sklearn_logistic(
    x_train: list[list[float]],
    y_train: list[int],
    config: TrainingConfig,
) -> tuple[list[float], list[float], list[float], float, list[int], str, float]:
    """Narrowly isolate third-party scikit-learn types behind strict Python primitives."""
    _apply_single_thread_blas_env()
    t_imp0 = time.monotonic()
    try:
        from sklearn.exceptions import ConvergenceWarning
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:
        raise LearningError("Optional ML training dependency is unavailable.") from exc
    cold_import_seconds = max(0.0, time.monotonic() - t_imp0)

    scaler: Any = StandardScaler()
    x_scaled: Any = scaler.fit_transform(x_train)

    clf: Any = LogisticRegression(
        C=config.c_regularization,
        solver=config.solver,
        max_iter=config.max_iter,
        random_state=config.random_state,
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ConvergenceWarning)
        clf.fit(x_scaled, y_train)
        if any(issubclass(w.category, ConvergenceWarning) for w in caught):
            raise LearningError("Candidate LogisticRegression failed to converge.")

    means = [float(v) for v in scaler.mean_.tolist()]
    scales = [float(v) if float(v) > 0.0 else 1.0 for v in scaler.scale_.tolist()]
    coefs = [float(v) for v in clf.coef_[0].tolist()]
    intercept = float(clf.intercept_[0])
    classes = [int(c) for c in clf.classes_.tolist()]
    try:
        sk_ver = importlib.metadata.version("scikit-learn")
    except importlib.metadata.PackageNotFoundError:
        sk_ver = "unknown"
    return means, scales, coefs, intercept, classes, f"scikit-learn=={sk_ver}", cold_import_seconds


def train_logistic_regression(
    train_obs: list[HistoricalFeedbackObservation],
    *,
    dataset_digest: str,
    model_id: str,
    trained_at: datetime,
    config: TrainingConfig | None = None,
) -> tuple[CandidateModelArtifact, LearningResourceMetrics]:
    """Train CPU-only LogisticRegression with deadline, thread, and sample bounds."""
    cfg = config or TrainingConfig()
    if len(train_obs) < 4:
        raise LearningError("Insufficient training samples.")
    if len(train_obs) > cfg.max_samples:
        raise LearningError("Training sample count exceeds configured max_samples.")
    labels = [int(o.label) for o in train_obs]
    if set(labels) != {0, 1}:
        raise LearningError("Training data must contain both classes 0 and 1.")

    x_train = [[float(v) for v in o.features] for o in train_obs]
    dataset_size_bytes = len(
        json.dumps([o.model_dump(mode="json") for o in train_obs], separators=(",", ":")).encode(
            "utf-8"
        )
    )

    tracemalloc.start()
    t0 = time.monotonic()
    try:
        means, scales, coefs, intercept, classes, dep_prov, cold_imp = _fit_sklearn_logistic(
            x_train, labels, cfg
        )
    except LearningError:
        tracemalloc.stop()
        raise
    except Exception:
        tracemalloc.stop()
        raise LearningError("Candidate model training failed.") from None
    total_elapsed = max(0.0, time.monotonic() - t0)
    _, py_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    if total_elapsed > cfg.training_timeout_seconds:
        raise LearningError("Candidate model training exceeded wall-clock deadline.")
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

    rss_bytes = 0
    if sys.platform != "win32":
        import resource

        rss_bytes = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024

    metrics = LearningResourceMetrics(
        cold_import_seconds=round(cold_imp, 6),
        training_seconds=round(max(0.0, total_elapsed - cold_imp), 6),
        total_seconds=round(total_elapsed, 6),
        python_peak_bytes=int(py_peak),
        process_peak_rss_bytes=rss_bytes,
        dataset_size_bytes=dataset_size_bytes,
        artifact_size_bytes=len(signed.model_dump_json().encode("utf-8")),
    )
    return signed, metrics


def measure_isolated_training_process(
    train_obs: list[HistoricalFeedbackObservation],
    *,
    timeout_seconds: float = 10.0,
) -> LearningResourceMetrics:
    """Measure fresh-process cold import, training time, and peak RSS via bounded JSON."""
    payload = json.dumps(
        {
            "x": [o.features for o in train_obs],
            "y": [int(o.label) for o in train_obs],
        },
        separators=(",", ":"),
    )
    script = (
        "import json, sys, time, tracemalloc\n"
        "t0 = time.monotonic()\n"
        "from sklearn.linear_model import LogisticRegression\n"
        "from sklearn.preprocessing import StandardScaler\n"
        "t_imp = time.monotonic() - t0\n"
        "data = json.loads(sys.stdin.read())\n"
        "tracemalloc.start()\n"
        "t1 = time.monotonic()\n"
        "sc = StandardScaler()\n"
        "xs = sc.fit_transform(data['x'])\n"
        "clf = LogisticRegression(random_state=42, max_iter=200).fit(xs, data['y'])\n"
        "t_fit = time.monotonic() - t1\n"
        "_, py_peak = tracemalloc.get_traced_memory()\n"
        "tracemalloc.stop()\n"
        "rss = 0\n"
        "if sys.platform != 'win32':\n"
        "    import resource\n"
        "    rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024\n"
        "print(json.dumps({'cold_import_seconds': t_imp, 'training_seconds': t_fit, "
        "'total_seconds': time.monotonic() - t0, 'python_peak_bytes': py_peak, "
        "'process_peak_rss_bytes': rss}))\n"
    )
    env = {**os.environ, **_BLAS_THREAD_ENV}
    try:
        proc = subprocess.run(
            [sys.executable, "-c", script],
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise LearningError("Isolated ML training subprocess exceeded deadline.") from None
    if proc.returncode != 0:
        raise LearningError("Isolated ML training subprocess failed.")
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise LearningError("Isolated ML training subprocess returned invalid JSON.") from None
    return LearningResourceMetrics(
        cold_import_seconds=round(float(parsed["cold_import_seconds"]), 6),
        training_seconds=round(float(parsed["training_seconds"]), 6),
        total_seconds=round(float(parsed["total_seconds"]), 6),
        python_peak_bytes=int(parsed["python_peak_bytes"]),
        process_peak_rss_bytes=int(parsed["process_peak_rss_bytes"]),
        dataset_size_bytes=len(payload.encode("utf-8")),
        artifact_size_bytes=0,
    )
