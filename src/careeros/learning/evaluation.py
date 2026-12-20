"""Fair comparative evaluation of candidate preference models vs baseline (`T-504`)."""

from __future__ import annotations

import random
from typing import Literal

from careeros.errors import LearningError
from careeros.learning.models import (
    EVALUATION_POLICY_VERSION,
    CandidateModelArtifact,
    EvaluationMetricsReport,
    HistoricalFeedbackObservation,
    compute_dataset_digest,
)
from careeros.learning.splitting import compute_connected_groups
from careeros.ranking.metrics import compute_ndcg_at_k


def _pairwise_accuracy(
    scores_by_idx: list[float],
    labels: list[int],
    project_ids: list[str],
) -> tuple[float | None, int]:
    correct = 0.0
    total = 0
    for i in range(len(labels)):
        if labels[i] != 1:
            continue
        for j in range(len(labels)):
            if labels[j] != 0 or project_ids[i] == project_ids[j]:
                continue
            total += 1
            if scores_by_idx[i] > scores_by_idx[j]:
                correct += 1.0
            elif scores_by_idx[i] == scores_by_idx[j]:
                correct += 0.5
    if total < 2:
        return None, total
    return correct / total, total


def _build_shared_cohort(
    eval_obs: list[HistoricalFeedbackObservation],
    cand_scores: list[float],
    base_scores: list[float],
) -> tuple[list[str], dict[str, float], dict[str, float], dict[str, float], bool]:
    """Construct ONE shared cohort per project_id independent of predicted scores.

    Repeated observations for the same project resolve deterministically to the latest
    `(feedback_occurred_at, feedback_event_id)` observation.
    """
    latest_by_proj: dict[str, tuple[HistoricalFeedbackObservation, float, float]] = {}
    labels_seen: dict[str, set[int]] = {}
    for obs, c_sc, b_sc in zip(eval_obs, cand_scores, base_scores, strict=True):
        labels_seen.setdefault(obs.target_project_id, set()).add(int(obs.label))
        prev = latest_by_proj.get(obs.target_project_id)
        if prev is None or (
            (obs.feedback_occurred_at, obs.feedback_event_id)
            > (prev[0].feedback_occurred_at, prev[0].feedback_event_id)
        ):
            latest_by_proj[obs.target_project_id] = (obs, c_sc, b_sc)

    had_contradictory = any(len(s) > 1 for s in labels_seen.values())
    project_ids = sorted(latest_by_proj.keys())
    rel_map = {pid: float(latest_by_proj[pid][0].label) for pid in project_ids}
    cand_map = {pid: latest_by_proj[pid][1] for pid in project_ids}
    base_map = {pid: latest_by_proj[pid][2] for pid in project_ids}
    return project_ids, rel_map, cand_map, base_map, had_contradictory


def evaluate_candidate_against_baseline(
    artifact: CandidateModelArtifact,
    eval_obs: list[HistoricalFeedbackObservation],
) -> EvaluationMetricsReport:
    """Evaluate validated candidate artifact fairly against baseline on one shared cohort."""
    if not artifact.verify_digest():
        raise LearningError("Candidate artifact failed digest verification.")

    ordered_eval = sorted(eval_obs, key=lambda o: (o.feedback_occurred_at, o.feedback_event_id))
    eval_split_digest = compute_dataset_digest(ordered_eval)

    groups = compute_connected_groups(ordered_eval)
    unique_groups = sorted(set(groups.values()))
    pos = sum(1 for o in ordered_eval if o.label == 1)
    neg = sum(1 for o in ordered_eval if o.label == 0)

    metric_status: dict[str, Literal["measured", "unavailable", "insufficient_support"]] = {}
    notes: list[str] = []

    if len(ordered_eval) < 2 or pos == 0 or neg == 0:
        metric_status["ndcg_at_4"] = "insufficient_support"
        metric_status["pairwise_accuracy"] = "insufficient_support"
        metric_status["classification_accuracy"] = (
            "insufficient_support" if not ordered_eval else "measured"
        )
        cls_acc = (
            sum(
                1
                for o in ordered_eval
                if (artifact.predict_probability(o.features) >= 0.5) == (o.label == 1)
            )
            / len(ordered_eval)
            if ordered_eval
            else None
        )
        notes.append("Held-out set lacks both positive and negative observations.")
        draft = EvaluationMetricsReport(
            model_id=artifact.model_id,
            parameter_digest=artifact.parameter_digest,
            dataset_digest=artifact.dataset_digest,
            eval_split_digest=eval_split_digest,
            evaluation_policy_version=EVALUATION_POLICY_VERSION,
            ndcg_at_4=None,
            baseline_ndcg_at_4=None,
            pairwise_accuracy=None,
            baseline_pairwise_accuracy=None,
            classification_accuracy=cls_acc,
            group_count=len(unique_groups),
            sample_count=len(ordered_eval),
            positive_count=pos,
            negative_count=neg,
            bootstrap_pairwise_range=None,
            metric_status=metric_status,
            improved_over_baseline=False,
            eligible_for_promotion=False,
            notes=notes,
            evaluation_digest=f"sha256:{'0' * 64}",
        )
        return draft.model_copy(
            update={"evaluation_digest": draft.compute_expected_evaluation_digest()}
        )

    cand_scores = [artifact.predict_probability(o.features) for o in ordered_eval]
    base_scores = [float(o.baseline_score) for o in ordered_eval]
    labels = [int(o.label) for o in ordered_eval]
    pids = [o.target_project_id for o in ordered_eval]

    cohort_ids, rel_map, cand_map, base_map, had_contradictory = _build_shared_cohort(
        ordered_eval, cand_scores, base_scores
    )
    if had_contradictory:
        notes.append("contradictory_eval_labels_resolved_to_latest")

    cand_ndcg: float | None = None
    base_ndcg: float | None = None
    if len(cohort_ids) >= 2 and sum(rel_map.values()) > 0.0 and len(set(rel_map.values())) > 1:
        cand_ranked = sorted(cohort_ids, key=lambda pid: (-cand_map[pid], pid))
        base_ranked = sorted(cohort_ids, key=lambda pid: (-base_map[pid], pid))
        cand_ndcg = compute_ndcg_at_k(cand_ranked, rel_map, k=4)
        base_ndcg = compute_ndcg_at_k(base_ranked, rel_map, k=4)

    cand_pw, pair_count = _pairwise_accuracy(cand_scores, labels, pids)
    base_pw, _ = _pairwise_accuracy(base_scores, labels, pids)
    cls_acc = sum(
        1 for sc, lbl in zip(cand_scores, labels, strict=True) if (sc >= 0.5) == (lbl == 1)
    ) / len(ordered_eval)

    metric_status["ndcg_at_4"] = (
        "measured" if cand_ndcg is not None and base_ndcg is not None else "insufficient_support"
    )
    metric_status["pairwise_accuracy"] = (
        "measured" if cand_pw is not None and base_pw is not None else "insufficient_support"
    )
    metric_status["classification_accuracy"] = "measured"

    # Range of 30 deterministic group-bootstrap resamples (NOT a calibrated confidence interval)
    bootstrap_range: float | None = None
    if cand_pw is not None and len(unique_groups) >= 2:
        rng = random.Random(42)
        by_group: dict[str, list[int]] = {}
        for idx, o in enumerate(ordered_eval):
            by_group.setdefault(groups[o.observation_id], []).append(idx)
        boot_vals: list[float] = []
        for _ in range(30):
            sampled_groups = [rng.choice(unique_groups) for _ in range(len(unique_groups))]
            idxs = [i for g in sampled_groups for i in by_group[g]]
            b_pw, _ = _pairwise_accuracy(
                [cand_scores[i] for i in idxs],
                [labels[i] for i in idxs],
                [pids[i] for i in idxs],
            )
            if b_pw is not None:
                boot_vals.append(b_pw)
        if boot_vals:
            bootstrap_range = round(max(boot_vals) - min(boot_vals), 6)

    improved = False
    if (
        cand_ndcg is not None
        and base_ndcg is not None
        and cand_pw is not None
        and base_pw is not None
    ):
        improved = (cand_ndcg > base_ndcg and cand_pw >= base_pw) or (
            cand_pw > base_pw and cand_ndcg >= base_ndcg
        )

    eligible = improved and len(unique_groups) >= 2 and pair_count >= 2
    if not improved:
        notes.append("Candidate did not outperform deterministic baseline on held-out metrics.")

    draft = EvaluationMetricsReport(
        model_id=artifact.model_id,
        parameter_digest=artifact.parameter_digest,
        dataset_digest=artifact.dataset_digest,
        eval_split_digest=eval_split_digest,
        evaluation_policy_version=EVALUATION_POLICY_VERSION,
        ndcg_at_4=cand_ndcg,
        baseline_ndcg_at_4=base_ndcg,
        pairwise_accuracy=cand_pw,
        baseline_pairwise_accuracy=base_pw,
        classification_accuracy=cls_acc,
        group_count=len(unique_groups),
        sample_count=len(ordered_eval),
        positive_count=pos,
        negative_count=neg,
        bootstrap_pairwise_range=bootstrap_range,
        metric_status=metric_status,
        improved_over_baseline=improved,
        eligible_for_promotion=eligible,
        notes=notes,
        evaluation_digest=f"sha256:{'0' * 64}",
    )
    return draft.model_copy(
        update={"evaluation_digest": draft.compute_expected_evaluation_digest()}
    )
