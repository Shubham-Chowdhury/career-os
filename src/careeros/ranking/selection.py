"""Deterministic featured selection, diversity, and 5-pp replacement (`MOD-05`)."""

from __future__ import annotations

from typing import Literal

from careeros.ranking.models import (
    EligibilityDecision,
    ProjectFeatureVector,
    ProjectScore,
    RankingPolicy,
    RankingReasonCode,
    SelectionDecision,
    SimilarityAssessment,
)
from careeros.ranking.similarity import assess_project_duplicates


def _stack_allows(
    candidate_id: str,
    selected_ids: list[str],
    *,
    vectors: dict[str, ProjectFeatureVector],
    pinned_set: set[str],
    max_per_stack: int,
) -> bool:
    if candidate_id in pinned_set:
        return True
    stack = vectors[candidate_id].primary_stack
    if stack is None:
        return True
    count = sum(1 for sid in selected_ids if vectors[sid].primary_stack == stack)
    return count < max_per_stack


def select_featured_projects(
    *,
    eligibility_decisions: list[EligibilityDecision],
    vectors: dict[str, ProjectFeatureVector],
    scores: dict[str, ProjectScore],
    policy: RankingPolicy,
    pinned_ids: list[str],
    excluded_ids: set[str],
    incumbent_featured_ids: list[str],
) -> tuple[
    list[str],
    list[str],
    list[str],
    list[str],
    list[str],
    list[SimilarityAssessment],
    list[SelectionDecision],
    list[str],
]:
    """Select featured projects deterministically with diversity and 5-pp replacement."""
    conflicts: list[str] = []
    elig_by_id = {d.project_id: d for d in eligibility_decisions}
    eligible_ids = [d.project_id for d in eligibility_decisions if d.eligible]
    eligible_set = set(eligible_ids)

    ordered_pins: list[str] = []
    seen_pins: set[str] = set()
    for pid in pinned_ids:
        if pid in excluded_ids:
            conflicts.append(f"Project '{pid}' is both pinned and excluded.")
            continue
        if pid in eligible_set and pid not in seen_pins:
            seen_pins.add(pid)
            ordered_pins.append(pid)

    pin_rank = {pid: idx for idx, pid in enumerate(ordered_pins)}
    pin_set = set(ordered_pins)

    def _rank_key(pid: str) -> tuple[int, int, int, int, float, str]:
        return (
            0 if pid in pin_set else 1,
            pin_rank.get(pid, 0),
            -scores[pid].total_score_bp,
            -scores[pid].career_relevance_score,
            -vectors[pid].updated_at.timestamp(),
            pid,
        )

    eligible_ranked = sorted(eligible_ids, key=_rank_key)
    rank_pos = {pid: idx for idx, pid in enumerate(eligible_ranked)}

    sim_assessments, suppressed_ids = assess_project_duplicates(
        eligible_ranked,
        vectors,
        similarity_threshold=policy.duplicate_similarity_threshold,
    )
    for sa in sim_assessments:
        if sa.is_duplicate and sa.project_a_id in pin_set and sa.project_b_id in pin_set:
            conflicts.append(
                f"Pinned projects '{sa.project_a_id}' and '{sa.project_b_id}' "
                "belong to the same duplicate group."
            )

    dedup_incumbents: list[str] = []
    seen_inc: set[str] = set()
    for inc in incumbent_featured_ids:
        if inc not in seen_inc:
            seen_inc.add(inc)
            dedup_incumbents.append(inc)

    active: list[str] = []
    removed_ineligible: list[str] = []
    for inc in dedup_incumbents:
        if inc not in eligible_set or inc in suppressed_ids:
            removed_ineligible.append(inc)
        else:
            active.append(inc)
    active.sort(key=lambda pid: rank_pos[pid])

    # Enforce featured_limit if existing active incumbents exceed limit
    replaced_out: set[str] = set()
    while len(active) > policy.featured_limit:
        non_pinned = [pid for pid in active if pid not in pin_set]
        victim = non_pinned[-1] if non_pinned else active[-1]
        active.remove(victim)
        replaced_out.add(victim)

    active_set = set(active)
    challengers = [
        pid for pid in eligible_ranked if pid not in suppressed_ids and pid not in active_set
    ]

    diversity_rejected: set[str] = set()
    added_vacant: set[str] = set()
    added_replaced: set[str] = set()
    retained_below_margin: set[str] = set()

    # 1. Fill vacant slots first (no 5-pp margin required)
    remaining_challengers: list[str] = []
    for cand in challengers:
        if len(active) < policy.featured_limit:
            if _stack_allows(
                cand,
                active,
                vectors=vectors,
                pinned_set=pin_set,
                max_per_stack=policy.diversity_max_per_stack,
            ):
                active.append(cand)
                active_set.add(cand)
                added_vacant.add(cand)
            else:
                diversity_rejected.add(cand)
        else:
            remaining_challengers.append(cand)

    # 2. Evaluate replacements against lowest-ranked non-pinned incumbent
    for cand in remaining_challengers:
        non_pinned_active = sorted(
            [pid for pid in active if pid not in pin_set],
            key=lambda pid: rank_pos[pid],
        )
        if not non_pinned_active:
            break
        victim = non_pinned_active[-1]
        trial_pool = [pid for pid in active if pid != victim]
        if not _stack_allows(
            cand,
            trial_pool,
            vectors=vectors,
            pinned_set=pin_set,
            max_per_stack=policy.diversity_max_per_stack,
        ):
            diversity_rejected.add(cand)
            continue

        margin_bp = scores[cand].total_score_bp - scores[victim].total_score_bp
        if cand in pin_set or margin_bp >= policy.replacement_threshold_bp:
            active.remove(victim)
            active.append(cand)
            active_set.add(cand)
            active_set.discard(victim)
            replaced_out.add(victim)
            added_replaced.add(cand)
        else:
            retained_below_margin.add(victim)

    selected_featured = sorted(active, key=lambda pid: rank_pos[pid])
    selected_set = set(selected_featured)
    incumbent_set = set(dedup_incumbents)

    retained_incumbents = [pid for pid in selected_featured if pid in incumbent_set]
    added_ids = [pid for pid in selected_featured if pid not in incumbent_set]
    removed_ids = [pid for pid in dedup_incumbents if pid not in selected_set]

    decisions: list[SelectionDecision] = []
    for dec in eligibility_decisions:
        pid = dec.project_id
        if not dec.eligible:
            reasons = list(dec.reason_codes)
            if pid in incumbent_set:
                reasons.append(RankingReasonCode.INELIGIBLE_INCUMBENT_REMOVED)
            decisions.append(
                SelectionDecision(
                    project_id=pid,
                    selected=False,
                    role="ineligible",
                    reason_codes=reasons,
                    score=None,
                )
            )
            continue

        sc = scores[pid].total_score
        reasons = list(scores[pid].reason_codes)
        if pid in selected_set:
            if pid in pin_set:
                reasons.append(RankingReasonCode.PINNED_BY_OWNER)
            role_val: Literal["featured", "retained_incumbent", "replacement_added"]
            if pid in added_vacant:
                role_val = "replacement_added" if incumbent_set else "featured"
                reasons.append(
                    RankingReasonCode.VACANT_SLOT_FILLED
                    if incumbent_set
                    else RankingReasonCode.SELECTED_TOP_RANK
                )
            elif pid in added_replaced:
                role_val = "replacement_added"
                reasons.append(RankingReasonCode.REPLACED_HIGHER_SCORE)
            elif pid in incumbent_set:
                role_val = "retained_incumbent"
                if pid in retained_below_margin:
                    reasons.append(RankingReasonCode.RETAINED_REPLACEMENT_THRESHOLD)
            else:
                role_val = "featured"
                reasons.append(RankingReasonCode.SELECTED_TOP_RANK)
            decisions.append(
                SelectionDecision(
                    project_id=pid,
                    selected=True,
                    role=role_val,
                    reason_codes=reasons,
                    score=sc,
                )
            )
        elif pid in replaced_out:
            reasons.append(RankingReasonCode.REPLACED_HIGHER_SCORE)
            decisions.append(
                SelectionDecision(
                    project_id=pid,
                    selected=False,
                    role="replaced_out",
                    reason_codes=reasons,
                    score=sc,
                )
            )
        else:
            if pid in suppressed_ids:
                reasons.append(RankingReasonCode.DUPLICATE_SUPPRESSED)
            elif pid in diversity_rejected:
                reasons.append(RankingReasonCode.DIVERSITY_LIMIT)
            decisions.append(
                SelectionDecision(
                    project_id=pid,
                    selected=False,
                    role="archived_non_featured",
                    reason_codes=reasons,
                    score=sc,
                )
            )

    for rem in removed_ineligible:
        if rem not in elig_by_id:
            decisions.append(
                SelectionDecision(
                    project_id=rem,
                    selected=False,
                    role="ineligible",
                    reason_codes=[RankingReasonCode.INELIGIBLE_INCUMBENT_REMOVED],
                    score=None,
                )
            )

    return (
        eligible_ranked,
        selected_featured,
        retained_incumbents,
        added_ids,
        removed_ids,
        sim_assessments,
        decisions,
        conflicts,
    )
