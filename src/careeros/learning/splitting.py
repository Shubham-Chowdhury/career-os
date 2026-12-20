"""Leakage-safe connected-group chronological splitting & adequacy checks (`T-504`)."""

from __future__ import annotations

from dataclasses import dataclass

from careeros.learning.models import (
    AdequacyPolicy,
    AdequacyReport,
    HistoricalFeedbackObservation,
)


@dataclass(frozen=True)
class SplitResult:
    """Deterministic train/eval partition with purged boundary-straddling groups."""

    adequate: bool
    reason: str
    adequacy: AdequacyReport
    train: list[HistoricalFeedbackObservation]
    eval_obs: list[HistoricalFeedbackObservation]
    purged_count: int


def compute_connected_groups(
    observations: list[HistoricalFeedbackObservation],
) -> dict[str, str]:
    """Map each observation_id to a deterministic connected-component group ID.

    Two observations share a group if they share ANY `group_keys` entry (project ID,
    explicit `group_id`, linked repository ID, or duplicate relationship), transitively.
    """
    parent: dict[int, int] = {i: i for i in range(len(observations))}

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    key_owner: dict[str, int] = {}
    for idx, obs in enumerate(observations):
        for gkey in obs.group_keys:
            first_idx = key_owner.get(gkey)
            if first_idx is None:
                key_owner[gkey] = idx
            else:
                _union(first_idx, idx)

    comp_label: dict[int, str] = {}
    for idx, obs in enumerate(observations):
        root = _find(idx)
        cur = comp_label.get(root)
        if cur is None or obs.observation_id < cur:
            comp_label[root] = obs.observation_id

    return {obs.observation_id: comp_label[_find(idx)] for idx, obs in enumerate(observations)}


def evaluate_adequacy(
    observations: list[HistoricalFeedbackObservation],
    policy: AdequacyPolicy,
) -> AdequacyReport:
    """Check whether observations satisfy minimum sample, group, and class counts."""
    groups = compute_connected_groups(observations)
    unique_groups = set(groups.values())
    pos = sum(1 for o in observations if o.label == 1)
    neg = sum(1 for o in observations if o.label == 0)

    if len(observations) < policy.min_samples:
        return AdequacyReport(
            adequate=False,
            reason=f"insufficient_samples:{len(observations)}<{policy.min_samples}",
            sample_count=len(observations),
            group_count=len(unique_groups),
            positive_count=pos,
            negative_count=neg,
        )
    if len(unique_groups) < policy.min_groups:
        return AdequacyReport(
            adequate=False,
            reason=f"insufficient_groups:{len(unique_groups)}<{policy.min_groups}",
            sample_count=len(observations),
            group_count=len(unique_groups),
            positive_count=pos,
            negative_count=neg,
        )
    if pos < policy.min_positive or neg < policy.min_negative:
        return AdequacyReport(
            adequate=False,
            reason="insufficient_class_balance",
            sample_count=len(observations),
            group_count=len(unique_groups),
            positive_count=pos,
            negative_count=neg,
        )
    return AdequacyReport(
        adequate=True,
        reason="adequate_for_experimental_split",
        sample_count=len(observations),
        group_count=len(unique_groups),
        positive_count=pos,
        negative_count=neg,
    )


def chronological_group_split(
    observations: list[HistoricalFeedbackObservation],
    *,
    policy: AdequacyPolicy | None = None,
    eval_fraction: float = 0.25,
) -> SplitResult:
    """Split observations chronologically while purging boundary-straddling connected groups."""
    pol = policy or AdequacyPolicy()
    ordered = sorted(observations, key=lambda o: (o.feedback_occurred_at, o.feedback_event_id))
    overall_adequacy = evaluate_adequacy(ordered, pol)
    if not overall_adequacy.adequate:
        return SplitResult(
            adequate=False,
            reason=overall_adequacy.reason,
            adequacy=overall_adequacy,
            train=[],
            eval_obs=[],
            purged_count=0,
        )

    groups = compute_connected_groups(ordered)
    # Try candidate split cutoffs around (1 - eval_fraction) to find a valid group-disjoint split
    n = len(ordered)
    default_cut = max(1, min(n - 1, int(round(n * (1.0 - eval_fraction)))))
    candidate_cuts = [default_cut] + [
        c for delta in range(1, n) for c in (default_cut - delta, default_cut + delta) if 1 <= c < n
    ]

    for cut in candidate_cuts:
        cutoff_time = ordered[cut].feedback_occurred_at
        raw_train = [o for o in ordered if o.feedback_occurred_at < cutoff_time]
        raw_eval = [o for o in ordered if o.feedback_occurred_at >= cutoff_time]
        if not raw_train or not raw_eval:
            continue

        train_groups = {groups[o.observation_id] for o in raw_train}
        eval_groups = {groups[o.observation_id] for o in raw_eval}
        overlapping = train_groups & eval_groups

        clean_train = [o for o in raw_train if groups[o.observation_id] not in overlapping]
        clean_eval = [o for o in raw_eval if groups[o.observation_id] not in overlapping]

        t_pos = sum(1 for o in clean_train if o.label == 1)
        t_neg = sum(1 for o in clean_train if o.label == 0)
        e_pos = sum(1 for o in clean_eval if o.label == 1)
        e_neg = sum(1 for o in clean_eval if o.label == 0)
        e_groups = {groups[o.observation_id] for o in clean_eval}
        t_groups = {groups[o.observation_id] for o in clean_train}

        if (
            len(clean_train) >= 10
            and len(t_groups) >= 3
            and t_pos >= 2
            and t_neg >= 2
            and len(clean_eval) >= pol.min_eval_samples
            and len(e_groups) >= pol.min_eval_groups
            and e_pos >= pol.min_eval_positive
            and e_neg >= pol.min_eval_negative
        ):
            purged = len(ordered) - len(clean_train) - len(clean_eval)
            return SplitResult(
                adequate=True,
                reason="leakage_safe_chronological_group_split",
                adequacy=overall_adequacy,
                train=clean_train,
                eval_obs=clean_eval,
                purged_count=purged,
            )

    return SplitResult(
        adequate=False,
        reason="impossible_leakage_safe_split",
        adequacy=overall_adequacy,
        train=[],
        eval_obs=[],
        purged_count=0,
    )
