"""Deterministic ranking evaluation metrics (`MOD-05`: NDCG@k and churn)."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

from careeros.errors import InputValidationError


def compute_ndcg_at_k(
    ranked_ids: Sequence[str],
    relevance_by_id: Mapping[str, float],
    *,
    k: int = 4,
) -> float:
    """Compute Normalised Discounted Cumulative Gain at rank k.

    Handles empty ground truth (0.0), empty ranked results (0.0), tied labels,
    and variable lengths. Rejects duplicate ranked IDs and negative/non-finite relevance.
    """
    if k < 1:
        raise InputValidationError("k must be >= 1.")
    if len(set(ranked_ids)) != len(ranked_ids):
        raise InputValidationError("ranked_ids must not contain duplicates.")

    for pid, rel in relevance_by_id.items():
        if not math.isfinite(rel) or rel < 0.0:
            raise InputValidationError(f"Invalid relevance value for '{pid}'.")

    if not ranked_ids or not relevance_by_id:
        return 0.0

    def _dcg(rels: Sequence[float]) -> float:
        total = 0.0
        for idx, rel in enumerate(rels[:k]):
            if rel > 0.0:
                total += (2.0**rel - 1.0) / math.log2(idx + 2)
        return total

    actual_rels = [float(relevance_by_id.get(pid, 0.0)) for pid in ranked_ids[:k]]
    ideal_rels = sorted((float(v) for v in relevance_by_id.values()), reverse=True)[:k]
    idcg = _dcg(ideal_rels)
    if idcg <= 0.0:
        return 0.0
    return _dcg(actual_rels) / idcg


def compute_replacement_churn(
    previous_featured_ids: Sequence[str],
    current_featured_ids: Sequence[str],
) -> float:
    """Compute fraction of previous featured projects replaced in current selection."""
    prev_set = set(previous_featured_ids)
    curr_set = set(current_featured_ids)
    if not prev_set:
        return 0.0
    removed_count = len(prev_set - curr_set)
    return removed_count / len(prev_set)
