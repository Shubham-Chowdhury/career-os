"""Authoritative three-way (A/B/C) portfolio content reconciliation (`MOD-06B`)."""

from __future__ import annotations

from typing import Any, Literal

from careeros.portfolio.models import (
    BaselineSnapshot,
    ChangePlan,
    ConflictReason,
    ConflictRecord,
    FieldChange,
    OwnershipPolicy,
    PortfolioContent,
)
from careeros.portfolio.ownership import resolve_ownership


class _AbsentSentinel:
    """Distinguishes absent keys/items from explicit JSON null."""


_ABSENT = _AbsentSentinel()


def _reconcile_value(
    *,
    entity_kind: str,
    entity_id: str,
    field_name: str,
    field_key: str,
    val_a: Any,
    val_b: Any,
    val_c: Any,
    ownership: OwnershipPolicy,
    changes: list[FieldChange],
    conflicts: list[ConflictRecord],
    owner_approved_shared: bool = False,
) -> Any:
    """Apply authoritative A/B/C three-way rules to one field value."""
    a_pres = val_a is not _ABSENT
    b_pres = val_b is not _ABSENT
    c_pres = val_c is not _ABSENT

    if ownership == OwnershipPolicy.IMMUTABLE:
        if c_pres and val_c != val_b:
            conflicts.append(
                ConflictRecord(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    reason=ConflictReason.IMMUTABLE_FIELD_BLOCKED,
                    ownership=ownership,
                    detail="Attempted modification of IMMUTABLE field.",
                )
            )
            changes.append(
                FieldChange(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    ownership=ownership,
                    action="blocked",
                    reason="immutable_field_blocked",
                    baseline_present=a_pres,
                    current_present=b_pres,
                    proposal_present=c_pres,
                )
            )
        return val_b

    if ownership == OwnershipPolicy.PRIVATE_ONLY:
        if c_pres:
            conflicts.append(
                ConflictRecord(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    reason=ConflictReason.PRIVATE_ONLY_FIELD_BLOCKED,
                    ownership=ownership,
                    detail="Attempted export of PRIVATE_ONLY field.",
                )
            )
            changes.append(
                FieldChange(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    ownership=ownership,
                    action="blocked",
                    reason="private_only_field_blocked",
                    baseline_present=a_pres,
                    current_present=b_pres,
                    proposal_present=c_pres,
                )
            )
        return val_b

    if ownership == OwnershipPolicy.OWNER_MANAGED:
        if field_name == "image_ref" and b_pres and c_pres and val_b != val_a and val_b != val_c:
            conflicts.append(
                ConflictRecord(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    reason=ConflictReason.MANUAL_IMAGE_REPLACEMENT,
                    ownership=ownership,
                    detail="Owner replaced project image; preserving owner asset.",
                )
            )
        elif field_name == "display_order" and b_pres and c_pres and val_b != val_a:
            conflicts.append(
                ConflictRecord(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    reason=ConflictReason.MANUAL_REORDER,
                    ownership=ownership,
                    detail="Owner manually reordered item; preserving owner order.",
                )
            )
        if val_b != val_c:
            changes.append(
                FieldChange(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    ownership=ownership,
                    action="keep_owner",
                    reason="owner_managed_preserved",
                    baseline_present=a_pres,
                    current_present=b_pres,
                    proposal_present=c_pres,
                )
            )
        return val_b

    # Scenario 3: B == C (already matches proposal)
    if b_pres == c_pres and val_b == val_c:
        changes.append(
            FieldChange(
                entity_kind=entity_kind,
                entity_id=entity_id,
                field_path=field_key,
                ownership=ownership,
                action="no_op",
                reason="already_matches_proposal",
                baseline_present=a_pres,
                current_present=b_pres,
                proposal_present=c_pres,
            )
        )
        return val_b

    # Scenario 2: C == A (proposal unchanged; keep owner B)
    if a_pres == c_pres and val_c == val_a:
        changes.append(
            FieldChange(
                entity_kind=entity_kind,
                entity_id=entity_id,
                field_path=field_key,
                ownership=ownership,
                action="keep_owner",
                reason="proposal_unchanged_from_baseline",
                baseline_present=a_pres,
                current_present=b_pres,
                proposal_present=c_pres,
            )
        )
        return val_b

    # Scenario 5: Manual deletion (A had value, B deleted/missing)
    if a_pres and not b_pres and c_pres:
        conflicts.append(
            ConflictRecord(
                entity_kind=entity_kind,
                entity_id=entity_id,
                field_path=field_key,
                reason=ConflictReason.MANUAL_DELETION,
                ownership=ownership,
                detail="Field/item was manually deleted; refusing auto-restore.",
            )
        )
        changes.append(
            FieldChange(
                entity_kind=entity_kind,
                entity_id=entity_id,
                field_path=field_key,
                ownership=ownership,
                action="preserve_deletion",
                reason="manual_deletion_preserved",
                baseline_present=a_pres,
                current_present=b_pres,
                proposal_present=c_pres,
            )
        )
        return val_b

    # Scenario 1: B == A (safe fast-forward for CAREEROS_MANAGED; approval for SHARED_REVIEW)
    if a_pres == b_pres and val_b == val_a:
        if ownership == OwnershipPolicy.SHARED_REVIEW and not owner_approved_shared:
            conflicts.append(
                ConflictRecord(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    reason=ConflictReason.SHARED_REVIEW_REQUIRED,
                    ownership=ownership,
                    detail="Shared-review field requires explicit owner approval.",
                )
            )
            changes.append(
                FieldChange(
                    entity_kind=entity_kind,
                    entity_id=entity_id,
                    field_path=field_key,
                    ownership=ownership,
                    action="conflict",
                    reason="shared_review_required",
                    baseline_present=a_pres,
                    current_present=b_pres,
                    proposal_present=c_pres,
                )
            )
            return val_b
        changes.append(
            FieldChange(
                entity_kind=entity_kind,
                entity_id=entity_id,
                field_path=field_key,
                ownership=ownership,
                action="apply",
                reason="fast_forward_from_baseline",
                baseline_present=a_pres,
                current_present=b_pres,
                proposal_present=c_pres,
            )
        )
        return val_c

    # Scenario 4: Three-way conflict (A != B != C)
    conflicts.append(
        ConflictRecord(
            entity_kind=entity_kind,
            entity_id=entity_id,
            field_path=field_key,
            reason=ConflictReason.THREE_WAY_CONFLICT,
            ownership=ownership,
            detail="Both current content and proposal diverged from baseline.",
        )
    )
    changes.append(
        FieldChange(
            entity_kind=entity_kind,
            entity_id=entity_id,
            field_path=field_key,
            ownership=ownership,
            action="conflict",
            reason="three_way_conflict",
            baseline_present=a_pres,
            current_present=b_pres,
            proposal_present=c_pres,
        )
    )
    return val_b


def _reconcile_collection(
    *,
    collection_name: str,
    items_a: list[dict[str, Any]],
    items_b: list[dict[str, Any]],
    items_c: list[dict[str, Any]],
    ownership_overrides: dict[str, OwnershipPolicy] | None,
    changes: list[FieldChange],
    conflicts: list[ConflictRecord],
    owner_approved_shared: bool,
) -> list[dict[str, Any]]:
    """Reconcile a list of entities strictly by stable `id` (never array index)."""
    map_a = {str(x["id"]): x for x in items_a}
    map_b = {str(x["id"]): x for x in items_b}
    map_c = {str(x["id"]): x for x in items_c}

    # Preserve owner's ordering from B first, then append newly proposed IDs from C
    ordered_ids: list[str] = list(map_b.keys())
    for cid in map_c:
        if cid not in map_b:
            ordered_ids.append(cid)

    merged: list[dict[str, Any]] = []
    for eid in ordered_ids:
        ea = map_a.get(eid)
        eb = map_b.get(eid)
        ec = map_c.get(eid)

        # Item manually deleted in B (present in A, absent in B) -> preserve deletion
        if ea is not None and eb is None:
            if ec is not None:
                conflicts.append(
                    ConflictRecord(
                        entity_kind=collection_name,
                        entity_id=eid,
                        field_path=f"{collection_name}.{eid}",
                        reason=ConflictReason.MANUAL_DELETION,
                        ownership=OwnershipPolicy.OWNER_MANAGED,
                        detail="Entity deleted manually in current portfolio; not restored.",
                    )
                )
                changes.append(
                    FieldChange(
                        entity_kind=collection_name,
                        entity_id=eid,
                        field_path=f"{collection_name}.{eid}",
                        ownership=OwnershipPolicy.OWNER_MANAGED,
                        action="preserve_deletion",
                        reason="entity_manual_deletion_preserved",
                        baseline_present=True,
                        current_present=False,
                        proposal_present=True,
                    )
                )
            continue

        # New entity added in C (not in A or B)
        if ea is None and eb is None and ec is not None:
            changes.append(
                FieldChange(
                    entity_kind=collection_name,
                    entity_id=eid,
                    field_path=f"{collection_name}.{eid}",
                    ownership=OwnershipPolicy.CAREEROS_MANAGED,
                    action="apply",
                    reason="new_entity_proposed",
                    baseline_present=False,
                    current_present=False,
                    proposal_present=True,
                )
            )
            merged.append(dict(ec))
            continue

        # Owner-only entity in B (absent in C) -> preserve untouched
        if eb is not None and ec is None:
            changes.append(
                FieldChange(
                    entity_kind=collection_name,
                    entity_id=eid,
                    field_path=f"{collection_name}.{eid}",
                    ownership=OwnershipPolicy.OWNER_MANAGED,
                    action="keep_owner",
                    reason="owner_entity_preserved",
                    baseline_present=ea is not None,
                    current_present=True,
                    proposal_present=False,
                )
            )
            merged.append(dict(eb))
            continue

        # Present in both B and C -> field-level reconciliation
        assert eb is not None and ec is not None
        out: dict[str, Any] = {"id": eid}
        all_fields = sorted((set(eb.keys()) | set(ec.keys()) | set((ea or {}).keys())) - {"id"})
        for fname in all_fields:
            field_key = f"{collection_name}.{fname}"
            policy = resolve_ownership(field_key, ownership_overrides)
            va = ea[fname] if ea is not None and fname in ea else _ABSENT
            vb = eb[fname] if fname in eb else _ABSENT
            vc = ec[fname] if fname in ec else _ABSENT
            chosen = _reconcile_value(
                entity_kind=collection_name,
                entity_id=eid,
                field_name=fname,
                field_key=field_key,
                val_a=va,
                val_b=vb,
                val_c=vc,
                ownership=policy,
                changes=changes,
                conflicts=conflicts,
                owner_approved_shared=owner_approved_shared,
            )
            if chosen is not _ABSENT:
                out[fname] = chosen
        merged.append(out)

    return merged


def plan_three_way_changes(
    *,
    baseline_a: BaselineSnapshot,
    current_b: PortfolioContent,
    proposal_c: PortfolioContent,
    current_presentation_digests: dict[str, str] | None = None,
    ownership_overrides: dict[str, OwnershipPolicy] | None = None,
    owner_approved_shared: bool = False,
) -> ChangePlan:
    """Compute authoritative three-way A/B/C ChangePlan without advancing baseline."""
    changes: list[FieldChange] = []
    conflicts: list[ConflictRecord] = []
    blockers: list[str] = []

    base_dict = baseline_a.content.model_dump(mode="python")
    curr_dict = current_b.model_dump(mode="python")
    prop_dict = proposal_c.model_dump(mode="python")

    # Scenario 10: Detect presentation redesign via immutable file digests
    if current_presentation_digests is not None and baseline_a.presentation_digests:
        for path, old_dig in sorted(baseline_a.presentation_digests.items()):
            new_dig = current_presentation_digests.get(path)
            if new_dig is not None and new_dig != old_dig:
                conflicts.append(
                    ConflictRecord(
                        entity_kind="presentation",
                        entity_id=path,
                        field_path="presentation",
                        reason=ConflictReason.PRESENTATION_REDESIGNED,
                        ownership=OwnershipPolicy.IMMUTABLE,
                        detail="Presentation file digest changed; visual review required.",
                    )
                )

    merged_dict: dict[str, Any] = {"schema_version": current_b.schema_version}
    for col in ("projects", "certifications", "skills", "achievements", "educations"):
        merged_dict[col] = _reconcile_collection(
            collection_name=col,
            items_a=list(base_dict.get(col, [])),
            items_b=list(curr_dict.get(col, [])),
            items_c=list(prop_dict.get(col, [])),
            ownership_overrides=ownership_overrides,
            changes=changes,
            conflicts=conflicts,
            owner_approved_shared=owner_approved_shared,
        )

    # Scenario 12: Public CV SHA-256 manual replacement detection
    cv_a = base_dict.get("public_cv")
    cv_b = curr_dict.get("public_cv")
    cv_c = prop_dict.get("public_cv")
    if cv_a is not None and cv_b is not None and cv_b != cv_a and cv_c != cv_b:
        conflicts.append(
            ConflictRecord(
                entity_kind="public_cv",
                entity_id=str(cv_b.get("artifact_id", "public_cv")),
                field_path="public_cv",
                reason=ConflictReason.MANUAL_CV_REPLACEMENT,
                ownership=OwnershipPolicy.CAREEROS_MANAGED,
                detail="Public CV SHA-256 differs from baseline; refusing auto-overwrite.",
            )
        )
        changes.append(
            FieldChange(
                entity_kind="public_cv",
                entity_id=str(cv_b.get("artifact_id", "public_cv")),
                field_path="public_cv",
                ownership=OwnershipPolicy.CAREEROS_MANAGED,
                action="conflict",
                reason="manual_cv_replacement",
                baseline_present=True,
                current_present=True,
                proposal_present=cv_c is not None,
            )
        )
        merged_dict["public_cv"] = cv_b
    elif cv_b == cv_a:
        merged_dict["public_cv"] = cv_c
        if cv_c != cv_b:
            changes.append(
                FieldChange(
                    entity_kind="public_cv",
                    entity_id=str((cv_c or {}).get("artifact_id", "public_cv")),
                    field_path="public_cv",
                    ownership=OwnershipPolicy.CAREEROS_MANAGED,
                    action="apply",
                    reason="fast_forward_public_cv",
                    baseline_present=cv_a is not None,
                    current_present=cv_b is not None,
                    proposal_present=cv_c is not None,
                )
            )
    else:
        merged_dict["public_cv"] = cv_b

    # Scenario 7: Preserve owner-authored custom_sections untouched
    merged_dict["custom_sections"] = dict(curr_dict.get("custom_sections", {}))

    merged_content = PortfolioContent.model_validate(merged_dict)
    base_digest = baseline_a.content_digest
    curr_digest = current_b.compute_digest()
    prop_digest = proposal_c.compute_digest()
    merged_digest = merged_content.compute_digest()

    # Scenario 3: Convergence recommendation when B == C but B != A
    converge = curr_digest == prop_digest and curr_digest != base_digest
    has_blocking = any(
        c.reason
        in (
            ConflictReason.IMMUTABLE_FIELD_BLOCKED,
            ConflictReason.PRIVATE_ONLY_FIELD_BLOCKED,
            ConflictReason.UNAUTHORIZED_OR_UNKNOWN_DATA,
            ConflictReason.FRAMEWORK_CHANGED,
            ConflictReason.CONTENT_FILE_MOVED,
        )
        for c in conflicts
    )
    has_apply = any(ch.action == "apply" for ch in changes)
    needs_approval = any(
        c.reason
        in (
            ConflictReason.THREE_WAY_CONFLICT,
            ConflictReason.MANUAL_CV_REPLACEMENT,
            ConflictReason.SHARED_REVIEW_REQUIRED,
            ConflictReason.PRESENTATION_REDESIGNED,
        )
        for c in conflicts
    )

    status: Literal["no_op", "ready_to_apply", "awaiting_approval", "blocked"]
    if has_blocking or blockers:
        status = "blocked"
    elif needs_approval:
        status = "awaiting_approval"
    elif has_apply and merged_digest != curr_digest:
        status = "ready_to_apply"
    else:
        status = "no_op"

    plan_digest = ChangePlan.compute_plan_digest(
        baseline_digest=base_digest,
        current_digest=curr_digest,
        proposal_digest=prop_digest,
        merged_digest=merged_digest,
        status=status,
    )
    return ChangePlan(
        status=status,
        baseline_digest=base_digest,
        current_digest=curr_digest,
        proposal_digest=prop_digest,
        merged_content=merged_content,
        merged_digest=merged_digest,
        converge_baseline_recommended=converge,
        changes=changes,
        conflicts=conflicts,
        blockers=sorted(set(blockers)),
        plan_digest=plan_digest,
    )
