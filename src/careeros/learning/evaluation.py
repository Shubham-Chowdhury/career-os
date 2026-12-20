"""Comparative evaluation of candidate preference models vs deterministic baseline (`T-504`)."""

from __future__ import annotations

import random
from typing import Literal

from careeros.errors import LearningError
from careeros.learning.models import (
    CandidateModelArtifact,
    EvaluationMetricsReport,
    HistoricalFeedbackObservation,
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


def _cohort_ndcg(
    scores: list[float],
    labels: list[int],
    project_ids: list[str],
) -> float | None:
    # Collapse to latest/max score per unique project_id for NDCG@4 cohort evaluation
    best_by_proj: dict[str, tuple[float, float]] = {}
    for pid, sc, lbl in zip(project_ids, scores, labels, strict=True):
        prev = best_by_proj.get(pid)
        if prev is None or sc > prev[0]:
            best_by_proj[pid] = (sc, float(lbl))
    if len(best_by_proj) < 2:
        return None
    rel_map = {pid: val[1] for pid, val in best_by_proj.items()}
    if sum(rel_map.values()) <= 0.0:
        return None
    ranked = [
        pid for pid, _ in sorted(best_by_proj.items(), key=lambda item: (-item[1][0], item[0]))
    ]
    return compute_ndcg_at_k(ranked, rel_map, k=4)


def evaluate_candidate_against_baseline(
    artifact: CandidateModelArtifact,
    eval_obs: list[HistoricalFeedbackObservation],
) -> EvaluationMetricsReport:
    """Evaluate validated candidate artifact against deterministic baseline on eval_obs."""
    if not artifact.verify_digest():
        raise LearningError("Candidate artifact failed digest verification.")

    groups = compute_connected_groups(eval_obs)
    unique_groups = sorted(set(groups.values()))
    pos = sum(1 for o in eval_obs if o.label == 1)
    neg = sum(1 for o in eval_obs if o.label == 0)

    metric_status: dict[str, Literal["measured", "unavailable", "insufficient_support"]] = {}
    notes: list[str] = []

    if len(eval_obs) < 2 or pos == 0 or neg == 0:
        metric_status["ndcg_at_4"] = "insufficient_support"
        metric_status["pairwise_accuracy"] = "insufficient_support"
        metric_status["classification_accuracy"] = (
            "insufficient_support" if not eval_obs else "measured"
        )
        cls_acc = (
            sum(
                1
                for o in eval_obs
                if (artifact.predict_probability(o.features) >= 0.5) == (o.label == 1)
            )
            / len(eval_obs)
            if eval_obs
            else None
        )
        notes.append("Held-out set lacks both positive and negative observations.")
        return EvaluationMetricsReport(
            ndcg_at_4=None,
            baseline_ndcg_at_4=None,
            pairwise_accuracy=None,
            baseline_pairwise_accuracy=None,
            classification_accuracy=cls_acc,
            group_count=len(unique_groups),
            sample_count=len(eval_obs),
            positive_count=pos,
            negative_count=neg,
            uncertainty_margin=None,
            metric_status=metric_status,
            improved_over_baseline=False,
            eligible_for_promotion=False,
            notes=notes,
        )

    cand_scores = [artifact.predict_probability(o.features) for o in eval_obs]
    base_scores = [float(o.baseline_score) for o in eval_obs]
    labels = [int(o.label) for o in eval_obs]
    pids = [o.target_project_id for o in eval_obs]

    cand_ndcg = _cohort_ndcg(cand_scores, labels, pids)
    base_ndcg = _cohort_ndcg(base_scores, labels, pids)
    cand_pw, pair_count = _pairwise_accuracy(cand_scores, labels, pids)
    base_pw, _ = _pairwise_accuracy(base_scores, labels, pids)
    cls_acc = sum(
        1 for sc, lbl in zip(cand_scores, labels, strict=True) if (sc >= 0.5) == (lbl == 1)
    ) / len(eval_obs)

    metric_status["ndcg_at_4"] = (
        "measured" if cand_ndcg is not None and base_ndcg is not None else "insufficient_support"
    )
    metric_status["pairwise_accuracy"] = (
        "measured" if cand_pw is not None and base_pw is not None else "insufficient_support"
    )
    metric_status["classification_accuracy"] = "measured"

    # Group-aware bootstrap uncertainty over pairwise accuracy (when measured)
    uncertainty: float | None = None
    if cand_pw is not None and len(unique_groups) >= 2:
        rng = random.Random(42)
        by_group: dict[str, list[int]] = {}
        for idx, o in enumerate(eval_obs):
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
            uncertainty = round(max(boot_vals) - min(boot_vals), 6)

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

    return EvaluationMetricsReport(
        ndcg_at_4=cand_ndcg,
        baseline_ndcg_at_4=base_ndcg,
        pairwise_accuracy=cand_pw,
        baseline_pairwise_accuracy=base_pw,
        classification_accuracy=cls_acc,
        group_count=len(unique_groups),
        sample_count=len(eval_obs),
        positive_count=pos,
        negative_count=neg,
        uncertainty_margin=uncertainty,
        metric_status=metric_status,
        improved_over_baseline=improved,
        eligible_for_promotion=eligible,
        notes=notes,
    )
