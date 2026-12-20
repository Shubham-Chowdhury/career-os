"""Isolated CPU-only ML training worker entrypoint (`python -m careeros.learning.worker`).

Executes single-thread scikit-learn LogisticRegression in a dedicated child process so
the parent process enforces true wall-clock deadlines and measures native worker RSS.
"""

from __future__ import annotations

import importlib.metadata
import json
import math
import os
import sys
import time
import tracemalloc
import warnings
from typing import Any

from careeros.errors import LearningError

_BLAS_THREAD_ENV: dict[str, str] = {
    "OMP_NUM_THREADS": "1",
    "OPENBLAS_NUM_THREADS": "1",
    "MKL_NUM_THREADS": "1",
    "NUMEXPR_NUM_THREADS": "1",
}


def _apply_single_thread_blas_env() -> None:
    for key, val in _BLAS_THREAD_ENV.items():
        os.environ.setdefault(key, val)


def _measure_linux_peak_rss_bytes() -> tuple[int | None, str]:
    if not sys.platform.startswith("linux"):
        return None, "unavailable"
    import resource

    rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024
    return (rss, "measured") if rss > 0 else (None, "unavailable")


def run_worker_payload(payload_raw: str) -> str:
    """Validate JSON training payload, fit bounded LogisticRegression, and return JSON."""
    _apply_single_thread_blas_env()
    try:
        parsed = json.loads(payload_raw)
    except json.JSONDecodeError as exc:
        raise LearningError("Invalid JSON payload for ML worker.") from exc
    if not isinstance(parsed, dict):
        raise LearningError("ML worker payload must be a JSON object.")

    x_raw = parsed.get("x")
    y_raw = parsed.get("y")
    cfg = parsed.get("config")
    if not isinstance(x_raw, list) or not isinstance(y_raw, list) or not isinstance(cfg, dict):
        raise LearningError("ML worker payload missing x, y, or config.")
    if len(x_raw) != len(y_raw) or len(x_raw) < 4:
        raise LearningError("ML worker received invalid sample counts.")
    max_samples = int(cfg.get("max_samples", 2000))
    if len(x_raw) > max_samples:
        raise LearningError("ML worker sample count exceeds configured max_samples.")

    x_train = [[float(v) for v in row] for row in x_raw]
    y_train = [int(v) for v in y_raw]
    if set(y_train) != {0, 1}:
        raise LearningError("Training data must contain both classes 0 and 1.")

    t_imp0 = time.monotonic()
    try:
        from sklearn.exceptions import ConvergenceWarning
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:
        raise LearningError("Optional ML training dependency is unavailable.") from exc
    cold_import_seconds = max(0.0, time.monotonic() - t_imp0)

    tracemalloc.start()
    t_fit0 = time.monotonic()
    try:
        scaler: Any = StandardScaler()
        x_scaled: Any = scaler.fit_transform(x_train)
        clf: Any = LogisticRegression(
            C=float(cfg.get("c_regularization", 1.0)),
            solver=str(cfg.get("solver", "lbfgs")),
            max_iter=int(cfg.get("max_iter", 200)),
            random_state=int(cfg.get("random_state", 42)),
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ConvergenceWarning)
            clf.fit(x_scaled, y_train)
            if any(issubclass(w.category, ConvergenceWarning) for w in caught):
                raise LearningError("Candidate LogisticRegression failed to converge.")
    except LearningError:
        tracemalloc.stop()
        raise
    except Exception as exc:
        tracemalloc.stop()
        raise LearningError("Candidate LogisticRegression fitting failed.") from exc

    training_seconds = max(0.0, time.monotonic() - t_fit0)
    _, py_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    means = [float(v) for v in scaler.mean_.tolist()]
    scales = [float(v) if float(v) > 0.0 else 1.0 for v in scaler.scale_.tolist()]
    coefs = [float(v) for v in clf.coef_[0].tolist()]
    intercept = float(clf.intercept_[0])
    classes = [int(c) for c in clf.classes_.tolist()]
    for val in [*means, *scales, *coefs, intercept]:
        if not math.isfinite(val):
            raise LearningError("Trained parameters contain non-finite values.")
    if classes != [0, 1]:
        raise LearningError("Unexpected trained class ordering.")

    try:
        sk_ver = importlib.metadata.version("scikit-learn")
    except importlib.metadata.PackageNotFoundError:
        sk_ver = "unknown"

    rss_bytes, rss_status = _measure_linux_peak_rss_bytes()
    return json.dumps(
        {
            "scaler_means": means,
            "scaler_scales": scales,
            "coefficients": coefs,
            "intercept": intercept,
            "classes": classes,
            "dependency_provenance": f"scikit-learn=={sk_ver}",
            "cold_import_seconds": round(cold_import_seconds, 6),
            "training_seconds": round(training_seconds, 6),
            "python_peak_bytes": int(py_peak),
            "process_peak_rss_bytes": rss_bytes,
            "rss_status": rss_status,
        },
        separators=(",", ":"),
    )


def main() -> int:
    """CLI entrypoint for isolated ML worker subprocess."""
    try:
        result = run_worker_payload(sys.stdin.read())
    except LearningError as exc:
        sys.stderr.write(f"{exc.message}\n")
        return 1
    except Exception:
        sys.stderr.write("Isolated ML worker failed unexpectedly.\n")
        return 1
    sys.stdout.write(result + "\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
