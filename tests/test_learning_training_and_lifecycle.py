"""Tests for CPU LogisticRegression training, artifact parity, lifecycle & metrics (F-J, N)."""

from __future__ import annotations

import json
import subprocess
import sys
import tracemalloc
from datetime import UTC, datetime, timedelta
from io import StringIO
from unittest.mock import MagicMock, patch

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
from careeros.learning.trainer import (
    measure_isolated_training_process,
    train_logistic_regression,
)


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
    assert res.runtime_seconds >= 0.0
    assert peak_bytes < 100 * 1024 * 1024
    assert res.resource_metrics is not None
    assert res.resource_metrics.artifact_size_bytes > 0
    assert res.resource_metrics.training_seconds >= 0.0
    if sys.platform.startswith("linux"):
        assert res.resource_metrics.rss_status == "measured"
        assert (res.resource_metrics.process_peak_rss_bytes or 0) > 0
    else:
        assert res.resource_metrics.rss_status == "unavailable"
        assert res.resource_metrics.process_peak_rss_bytes is None
    assert res.candidate_artifact is not None
    assert res.evaluation is not None
    assert res.evaluation.improved_over_baseline is True
    assert res.evaluation.eligible_for_promotion is True
    assert res.evaluation.metric_status["ndcg_at_4"] == "measured"
    assert res.evaluation.metric_status["pairwise_accuracy"] == "measured"

    # FIX-008: Isolated fresh-process RSS & timing measurement
    iso_metrics = measure_isolated_training_process(obs[:18], timeout_seconds=20.0)
    assert iso_metrics.total_seconds >= 0.0
    assert iso_metrics.dataset_size_bytes > 0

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

    # Group H: Insufficient support when eval set has single class + fair cohort checks
    single_class_rep = evaluate_candidate_against_baseline(art, [obs[0], obs[2]])
    assert single_class_rep.metric_status["ndcg_at_4"] == "insufficient_support"
    assert single_class_rep.eligible_for_promotion is False

    # Contradictory repeated project_id in eval_obs resolves fairly to latest observation
    rep_obs = list(obs[18:]) + [
        obs[18].model_copy(
            update={
                "observation_id": "obs_rep999",
                "feedback_event_id": "fb_rep999",
                "feedback_occurred_at": obs[18].feedback_occurred_at + timedelta(minutes=5),
                "label": 0,
            }
        )
    ]
    rep_eval = evaluate_candidate_against_baseline(art, rep_obs)
    assert "contradictory_eval_labels_resolved_to_latest" in rep_eval.notes

    # FIX-004 / ML-001: Tampering evaluation_metrics or eligible_for_promotion invalidates artifact
    tampered_eval = res.evaluation.model_copy(update={"eligible_for_promotion": False})
    tampered_art_eval = art.model_copy(update={"evaluation_metrics": tampered_eval})
    assert tampered_art_eval.verify_digest() is False
    with pytest.raises(LearningError):
        create_candidate_lifecycle_record(art, tampered_eval, created_at=trained_at)

    # Trainer, worker & registry error-guard branches (FIX-003 / FIX-004 / FIX-008)
    with pytest.raises(LearningError):
        train_logistic_regression(
            obs[:2],
            dataset_digest=ds.dataset_digest,
            model_id="mlv_tiny",
            trained_at=trained_at,
        )
    with pytest.raises(LearningError):
        train_logistic_regression(
            obs[:24],
            dataset_digest=ds.dataset_digest,
            model_id="mlv_maxs",
            trained_at=trained_at,
            config=TrainingConfig(max_samples=20),
        )
    with pytest.raises(LearningError):
        train_logistic_regression(
            [o for o in obs if o.label == 1][:6],
            dataset_digest=ds.dataset_digest,
            model_id="mlv_onecls",
            trained_at=trained_at,
        )

    # Real stalled worker subprocess is terminated and reaped on deadline expiry
    real_popen = subprocess.Popen

    def _stalled_popen(*args: object, **kwargs: object) -> subprocess.Popen[str]:
        return real_popen(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=sys.platform != "win32",
        )

    with patch("careeros.learning.trainer.subprocess.Popen", side_effect=_stalled_popen):
        with pytest.raises(LearningError, match="deadline"):
            train_logistic_regression(
                obs[:10],
                dataset_digest=ds.dataset_digest,
                model_id="mlv_timeout",
                trained_at=trained_at,
                config=TrainingConfig(training_timeout_seconds=0.1),
            )

    with patch("careeros.learning.trainer.subprocess.Popen", side_effect=OSError("spawn fail")):
        with pytest.raises(LearningError):
            train_logistic_regression(
                obs[:10],
                dataset_digest=ds.dataset_digest,
                model_id="mlv_oserr",
                trained_at=trained_at,
            )

    for mock_rc, mock_out, err_match in [
        (1, "", "failed"),
        (0, "not-json", "invalid JSON"),
        (0, "[]", "JSON object"),
        (0, json.dumps({"scaler_means": [0.0]}), "dimension"),
        (
            0,
            json.dumps(
                {
                    "scaler_means": [0.0] * 10,
                    "scaler_scales": [0.0] * 10,
                    "coefficients": [0.1] * 10,
                    "intercept": 0.0,
                    "classes": [0, 1],
                }
            ),
            "positive",
        ),
        (
            0,
            json.dumps(
                {
                    "scaler_means": [0.0] * 10,
                    "scaler_scales": [1.0] * 10,
                    "coefficients": [0.1] * 10,
                    "intercept": "bad",
                    "classes": [0, 1],
                }
            ),
            "finite",
        ),
        (
            0,
            json.dumps(
                {
                    "scaler_means": [0.0] * 10,
                    "scaler_scales": [1.0] * 10,
                    "coefficients": [0.1] * 10,
                    "intercept": 0.0,
                    "classes": [0, 2],
                }
            ),
            "class ordering",
        ),
    ]:
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = (mock_out, "")
        mock_proc.returncode = mock_rc
        with patch("careeros.learning.trainer.subprocess.Popen", return_value=mock_proc):
            with pytest.raises(LearningError, match=err_match):
                train_logistic_regression(
                    obs[:10],
                    dataset_digest=ds.dataset_digest,
                    model_id="mlv_badout",
                    trained_at=trained_at,
                )

    # Worker payload validation & convergence/dependency guards
    from careeros.learning.worker import main as worker_main
    from careeros.learning.worker import run_worker_payload

    for bad_payload in [
        "{bad",
        "[]",
        json.dumps({"x": "bad", "y": [], "config": {}}),
        json.dumps({"x": [[1.0] * 10], "y": [1], "config": {}}),
        json.dumps({"x": [[1.0] * 10] * 5, "y": [1, 0, 1, 0, 1], "config": {"max_samples": 4}}),
        json.dumps({"x": [[1.0] * 10] * 4, "y": [1, 1, 1, 1], "config": {}}),
    ]:
        with pytest.raises(LearningError):
            run_worker_payload(bad_payload)

    valid_worker_in = json.dumps(
        {
            "x": [o.features for o in obs[:10]],
            "y": [o.label for o in obs[:10]],
            "config": TrainingConfig().model_dump(mode="json"),
        }
    )
    with patch("sys.stdin", StringIO(valid_worker_in)), patch("sys.stdout", new_callable=StringIO):
        assert worker_main() == 0
    with patch("sys.stdin", StringIO("{bad")), patch("sys.stderr", new_callable=StringIO):
        assert worker_main() == 1

    # Registry create_candidate_lifecycle_record error guards
    for bad_c_art, bad_c_ev in [
        (tampered, res.evaluation),
        (art.model_copy(update={"artifact_schema_version": "1.0.0"}), res.evaluation),
        (art, res.evaluation.model_copy(update={"evaluation_digest": f"sha256:{'0' * 64}"})),
        (art, tampered_eval),
    ]:
        with pytest.raises((LearningError, ValidationError)):
            create_candidate_lifecycle_record(bad_c_art, bad_c_ev, created_at=trained_at)

    for bad_rec, bad_art, bad_ap in [
        (rec, tampered, good_appr),
        (
            rec.model_copy(
                update={"model_version": rec.model_version.model_copy(update={"id": "mlv_other99"})}
            ),
            art,
            good_appr,
        ),
        (
            rec.model_copy(
                update={
                    "model_version": rec.model_version.model_copy(
                        update={"dataset_digest": f"sha256:{'1' * 64}"}
                    )
                }
            ),
            art,
            good_appr,
        ),
        (rec.model_copy(update={"artifact_digest": f"sha256:{'0' * 64}"}), art, good_appr),
        (promoted, art, good_appr),
        (rec, art, None),
        (rec, art, good_appr.model_copy(update={"archived": True})),
        (rec, art, good_appr.model_copy(update={"privacy_tier": PrivacyClassification.PRIVATE})),
        (rec, art, good_appr.model_copy(update={"decision": "rejected"})),
    ]:
        with pytest.raises(LearningError):
            promote_candidate(bad_rec, bad_art, bad_ap, updated_at=trained_at)


def test_registry_trainer_and_worker_edge_guards() -> None:
    import builtins
    import importlib.metadata
    import warnings
    from typing import Any

    from careeros.learning.trainer import _terminate_and_reap_process
    from careeros.learning.worker import _measure_linux_peak_rss_bytes, run_worker_payload
    from careeros.learning.worker import main as worker_main

    obs = _build_corpus(24)
    ds = PreferenceDataset(observations=obs, dataset_digest=compute_dataset_digest(obs))
    trained_at = datetime(2026, 12, 10, 0, 0, 0, tzinfo=UTC)
    res = run_preference_learning_pipeline(ds, model_id="mlv_edge01", trained_at=trained_at)
    assert res.candidate_artifact is not None and res.evaluation is not None
    art = res.candidate_artifact
    ev = res.evaluation

    # FIX-004 Registry: optional None metrics, mismatched eval provenance, schema & eligible guards
    none_ev_draft = ev.model_copy(
        update={
            "ndcg_at_4": None,
            "pairwise_accuracy": None,
            "classification_accuracy": None,
            "eligible_for_promotion": False,
        }
    )
    none_ev = none_ev_draft.model_copy(
        update={"evaluation_digest": none_ev_draft.compute_expected_evaluation_digest()}
    )
    art_none_ev_draft = art.model_copy(update={"evaluation_metrics": none_ev})
    art_none_ev = art_none_ev_draft.model_copy(
        update={"artifact_digest": art_none_ev_draft.compute_expected_digest()}
    )
    rec_none = create_candidate_lifecycle_record(art_none_ev, none_ev, created_at=trained_at)
    assert rec_none.model_version.eval_metrics == {}
    assert rec_none.evaluation_passed is False

    bad_prov_ev_draft = ev.model_copy(update={"model_id": "mlv_other01"})
    bad_prov_ev = bad_prov_ev_draft.model_copy(
        update={"evaluation_digest": bad_prov_ev_draft.compute_expected_evaluation_digest()}
    )
    with pytest.raises(LearningError):
        create_candidate_lifecycle_record(art, bad_prov_ev, created_at=trained_at)

    appr_inelig = ApprovalRecord(
        id="appr_inelig01",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id=art_none_ev.model_id,
        target_digest=art_none_ev.artifact_digest,
        decision="approved",
        approved_at=trained_at,
        approver="owner",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=trained_at,
        updated_at=trained_at,
    )
    rec_sim_pass = rec_none.model_copy(update={"evaluation_passed": True})
    with pytest.raises(LearningError, match="not eligible"):
        promote_candidate(rec_sim_pass, art_none_ev, appr_inelig, updated_at=trained_at)

    rec_ok = create_candidate_lifecycle_record(art, ev, created_at=trained_at)
    with patch("careeros.learning.registry.ARTIFACT_SCHEMA_VERSION", "9.9.9"):
        with pytest.raises(LearningError, match="Unsupported model artifact schema"):
            create_candidate_lifecycle_record(art, ev, created_at=trained_at)
        with pytest.raises(LearningError, match="Unsupported candidate artifact schema"):
            promote_candidate(rec_ok, art, appr_inelig, updated_at=trained_at)

    # FIX-005 Trainer: cleanup fallback, non-POSIX path, non-finite & byte-budget guards
    mock_proc = MagicMock()
    mock_proc.pid = 999999
    mock_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd="py", timeout=2.0)
    with (
        patch("careeros.learning.trainer.sys.platform", "linux"),
        patch("careeros.learning.trainer.os.killpg", side_effect=OSError("no pg")),
    ):
        _terminate_and_reap_process(mock_proc)
    mock_proc.kill.assert_called_once()
    mock_proc.wait.assert_called_once()

    mock_win_proc = MagicMock()
    with patch("careeros.learning.trainer.sys.platform", "win32"):
        _terminate_and_reap_process(mock_win_proc)
    mock_win_proc.kill.assert_called_once()

    mock_ok_proc = MagicMock()
    mock_ok_proc.returncode = 0
    mock_ok_proc.communicate.return_value = (
        json.dumps(
            {
                "scaler_means": ["nan"] * 10,
                "scaler_scales": [1.0] * 10,
                "coefficients": [0.1] * 10,
                "intercept": 0.0,
                "classes": [0, 1],
            }
        ),
        "",
    )
    with (
        patch("careeros.learning.trainer.sys.platform", "win32"),
        patch("careeros.learning.trainer.subprocess.Popen", return_value=mock_ok_proc),
        pytest.raises(LearningError, match="non-finite"),
    ):
        train_logistic_regression(
            obs[:10], dataset_digest=ds.dataset_digest, model_id="mlv_nan01", trained_at=trained_at
        )

    bad_feat_obs = list(obs[:10])
    bad_feat_obs[0] = obs[0].model_copy(
        update={"features": [float("nan"), *obs[0].features[1:]]}
    )
    with pytest.raises(LearningError, match="non-finite"):
        train_logistic_regression(
            bad_feat_obs,
            dataset_digest=ds.dataset_digest,
            model_id="mlv_badf01",
            trained_at=trained_at,
        )

    with patch("careeros.learning.trainer.MAX_SERIALIZED_TRAINING_BYTES", 10):
        with pytest.raises(LearningError, match="byte budget"):
            train_logistic_regression(
                obs[:10],
                dataset_digest=ds.dataset_digest,
                model_id="mlv_big01",
                trained_at=trained_at,
            )

    with patch.object(CandidateModelArtifact, "verify_digest", return_value=False):
        with pytest.raises(LearningError, match="size or digest"):
            train_logistic_regression(
                obs[:10],
                dataset_digest=ds.dataset_digest,
                model_id="mlv_vfail",
                trained_at=trained_at,
            )

    # FIX-006 Worker: non-Linux RSS, missing sklearn, ConvergenceWarning, errors & CLI protocol
    with patch("careeros.learning.worker.sys.platform", "win32"):
        assert _measure_linux_peak_rss_bytes() == (None, "unavailable")

    valid_payload = json.dumps(
        {
            "x": [o.features for o in obs[:10]],
            "y": [o.label for o in obs[:10]],
            "config": TrainingConfig().model_dump(mode="json"),
        }
    )
    real_import = builtins.__import__

    def _no_sklearn(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("sklearn"):
            raise ImportError("no sklearn")
        return real_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=_no_sklearn):
        with pytest.raises(LearningError, match="unavailable"):
            run_worker_payload(valid_payload)

    from sklearn.exceptions import ConvergenceWarning

    class _Arr:
        def __init__(self, data: Any) -> None:
            self._data = data

        def tolist(self) -> Any:
            return self._data

    class _FakeScaler:
        mean_ = _Arr([0.0] * 10)
        scale_ = _Arr([1.0] * 10)

        def fit_transform(self, x: Any) -> Any:
            return x

    class _ConvClf:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def fit(self, x: Any, y: Any) -> _ConvClf:
            warnings.warn("did not converge", ConvergenceWarning, stacklevel=2)
            return self

    with (
        patch("sklearn.preprocessing.StandardScaler", _FakeScaler),
        patch("sklearn.linear_model.LogisticRegression", _ConvClf),
    ):
        with pytest.raises(LearningError, match="converge"):
            run_worker_payload(valid_payload)
        assert tracemalloc.is_tracing() is False

    class _BoomClf:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def fit(self, x: Any, y: Any) -> _BoomClf:
            raise RuntimeError("fit_boom")

    with (
        patch("sklearn.preprocessing.StandardScaler", _FakeScaler),
        patch("sklearn.linear_model.LogisticRegression", _BoomClf),
    ):
        with pytest.raises(LearningError, match="fitting failed"):
            run_worker_payload(valid_payload)
        assert tracemalloc.is_tracing() is False

    class _NanClf:
        coef_ = _Arr([[float("nan")] * 10])
        intercept_ = _Arr([0.0])
        classes_ = _Arr([0, 1])

        def __init__(self, **kwargs: Any) -> None:
            pass

        def fit(self, x: Any, y: Any) -> _NanClf:
            return self

    with (
        patch("sklearn.preprocessing.StandardScaler", _FakeScaler),
        patch("sklearn.linear_model.LogisticRegression", _NanClf),
    ):
        with pytest.raises(LearningError, match="non-finite"):
            run_worker_payload(valid_payload)

    class _BadClsClf:
        coef_ = _Arr([[0.1] * 10])
        intercept_ = _Arr([0.0])
        classes_ = _Arr([0, 2])

        def __init__(self, **kwargs: Any) -> None:
            pass

        def fit(self, x: Any, y: Any) -> _BadClsClf:
            return self

    with (
        patch("sklearn.preprocessing.StandardScaler", _FakeScaler),
        patch("sklearn.linear_model.LogisticRegression", _BadClsClf),
    ):
        with pytest.raises(LearningError, match="class ordering"):
            run_worker_payload(valid_payload)

    with patch(
        "careeros.learning.worker.importlib.metadata.version",
        side_effect=importlib.metadata.PackageNotFoundError,
    ):
        out_pkg = json.loads(run_worker_payload(valid_payload))
        assert out_pkg["dependency_provenance"] == "scikit-learn==unknown"

    err_buf = StringIO()
    with (
        patch("sys.stdin", StringIO("{}")),
        patch("sys.stderr", err_buf),
        patch(
            "careeros.learning.worker.run_worker_payload",
            side_effect=RuntimeError("canary_err"),
        ),
    ):
        assert worker_main() == 1
    assert "unexpectedly" in err_buf.getvalue()
    assert "canary_err" not in err_buf.getvalue()
