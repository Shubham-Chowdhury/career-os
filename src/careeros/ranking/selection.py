"""Deterministic featured selection, diversity, conflict blocking & 5-pp policy (`MOD-05`)."""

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
    bool,
    bool,
]:
    """Select featured projects deterministically with pins-first reconciliation & 5-pp policy."""
    conflicts: list[str] = []
    elig_by_id = {d.project_id: d for d in eligibility_decisions}
    eligible_ids = [d.project_id for d in eligibility_decisions if d.eligible]
    eligible_set = set(eligible_ids)

    ordered_pins: list[str] = []
    seen_pins: set[str] = set()
    conflicted_pin_ids: set[str] = set()
    for pid in pinned_ids:
        if pid in excluded_ids:
            conflicts.append("Pinned project conflicts with owner exclusion.")
            conflicted_pin_ids.add(pid)
            continue
        if pid not in eligible_set:
            conflicts.append("Pinned project is ineligible for publication.")
            conflicted_pin_ids.add(pid)
            continue
        if pid not in seen_pins:
            seen_pins.add(pid)
            ordered_pins.append(pid)

    if len(ordered_pins) > policy.featured_limit:
        conflicts.append("Eligible pinned projects exceed featured_limit.")
        conflicted_pin_ids.update(ordered_pins)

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

    sim_assessments, suppressed_ids, budget_exhausted = assess_project_duplicates(
        eligible_ranked,
        vectors,
        similarity_threshold=policy.duplicate_similarity_threshold,
        max_comparisons=policy.max_similarity_comparisons,
    )
    for sa in sim_assessments:
        if sa.is_duplicate and sa.project_a_id in pin_set and sa.project_b_id in pin_set:
            conflicts.append("Pinned projects belong to the same duplicate group.")
            conflicted_pin_ids.add(sa.project_a_id)
            conflicted_pin_ids.add(sa.project_b_id)

    conflict_blocked = bool(conflicts)
    if conflict_blocked or budget_exhausted:
        blocked_decisions: list[SelectionDecision] = []
        for dec in eligibility_decisions:
            pid = dec.project_id
            reasons = list(dec.reason_codes)
            if pid in conflicted_pin_ids:
                reasons.append(RankingReasonCode.CONFLICTING_PREFERENCE)
            elif dec.eligible:
                reasons.extend(scores[pid].reason_codes)
            blocked_decisions.append(
                SelectionDecision(
                    project_id=pid,
                    selected=False,
                    role="ineligible" if not dec.eligible else "archived_non_featured",
                    reason_codes=reasons,
                    score=scores[pid].total_score if dec.eligible else None,
                )
            )
        return (
            eligible_ranked,
            [],
            [],
            [],
            [],
            sim_assessments,
            blocked_decisions,
            conflicts,
            conflict_blocked,
            budget_exhausted,
        )

    dedup_incumbents: list[str] = []
    seen_inc: set[str] = set()
    for inc in incumbent_featured_ids:
        if inc not in seen_inc:
            seen_inc.add(inc)
            dedup_incumbents.append(inc)

    eligible_incumbents: list[str] = []
    removed_ineligible: list[str] = []
    for inc in dedup_incumbents:
        if inc not in eligible_set or inc in suppressed_ids:
            removed_ineligible.append(inc)
        else:
            eligible_incumbents.append(inc)
    eligible_incumbents.sort(key=lambda pid: rank_pos[pid])

    # R-010: Resolve all eligible owner pins FIRST (they count toward stack occupancy).
    active: list[str] = list(ordered_pins)
    incumbent_set = set(dedup_incumbents)
    added_pins: set[str] = {pid for pid in ordered_pins if pid not in incumbent_set}

    # Reconcile stack diversity BEFORE capacity so dual-violating incumbents get DIVERSITY_LIMIT.
    capacity_dropped_incumbents: set[str] = set()
    diversity_dropped_incumbents: set[str] = set()
    for inc in eligible_incumbents:
        if inc in pin_set:
            continue
        if not _stack_allows(
            inc,
            active,
            vectors=vectors,
            pinned_set=pin_set,
            max_per_stack=policy.diversity_max_per_stack,
        ):
            diversity_dropped_incumbents.add(inc)
            continue
        if len(active) >= policy.featured_limit:
            capacity_dropped_incumbents.add(inc)
            continue
        active.append(inc)

    active_set = set(active)
    challengers = [
        pid for pid in eligible_ranked if pid not in suppressed_ids and pid not in active_set
    ]

    diversity_rejected: set[str] = set(diversity_dropped_incumbents)
    added_vacant: set[str] = set()
    added_replaced: set[str] = set()
    replaced_out: set[str] = set()
    retained_below_margin: set[str] = set()

    # 1. Fill remaining vacant slots (no 5-pp margin required)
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

    # 2. Apply 5-pp hysteresis only after mandatory pin & diversity constraints are satisfied
    for cand in remaining_challengers:
        non_pinned_active = sorted(
            [pid for pid in active if pid not in pin_set],
            key=lambda pid: rank_pos[pid],
            reverse=True,
        )
        if not non_pinned_active:
            break

        chosen_victim: str | None = None
        saw_margin_block = False
        for victim in non_pinned_active:
            trial_pool = [pid for pid in active if pid != victim]
            if not _stack_allows(
                cand,
                trial_pool,
                vectors=vectors,
                pinned_set=pin_set,
                max_per_stack=policy.diversity_max_per_stack,
            ):
                continue
            margin_bp = scores[cand].total_score_bp - scores[victim].total_score_bp
            if margin_bp >= policy.replacement_threshold_bp:
                chosen_victim = victim
                break
            saw_margin_block = True
            retained_below_margin.add(victim)

        if chosen_victim is not None:
            active.remove(chosen_victim)
            active.append(cand)
            active_set.add(cand)
            active_set.discard(chosen_victim)
            replaced_out.add(chosen_victim)
            added_replaced.add(cand)
        elif not saw_margin_block:
            diversity_rejected.add(cand)

    selected_featured = sorted(active, key=lambda pid: rank_pos[pid])
    selected_set = set(selected_featured)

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
            if pid in added_pins:
                role_val = "replacement_added" if incumbent_set else "featured"
            elif pid in added_vacant:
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
        elif pid in capacity_dropped_incumbents:
            if added_pins:
                reasons.append(RankingReasonCode.PINNED_BY_OWNER)
                cap_role: Literal["replaced_out", "archived_non_featured"] = "replaced_out"
            else:
                reasons.append(RankingReasonCode.CAPACITY_LIMIT)
                cap_role = "archived_non_featured"
            decisions.append(
                SelectionDecision(
                    project_id=pid,
                    selected=False,
                    role=cap_role,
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
        conflict_blocked,
        budget_exhausted,
    )
