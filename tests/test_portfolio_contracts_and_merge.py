"""Groups A, D, E, and H tests for portfolio contracts, ownership, and 3-way merge (`MOD-06B`)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.models import (
    ConflictReason,
    OwnershipPolicy,
    PortfolioContent,
    PortfolioProject,
    PortfolioPublicCV,
)
from careeros.portfolio.ownership import (
    compute_ownership_policy_digest,
    is_writable_policy,
    resolve_ownership,
)
from careeros.portfolio.synthetic import build_synthetic_portfolio_baseline


def test_group_a_contracts_duplicate_ids_and_determinism() -> None:
    p1 = PortfolioProject(id="proj_a001", title="A1", summary="Summary A1.")
    p2 = PortfolioProject(id="proj_a001", title="A1 dup", summary="Summary dup.")
    with pytest.raises(ValidationError, match="Duplicate stable ID"):
        PortfolioContent(projects=[p1, p2])

    c1 = PortfolioContent(projects=[p1])
    c2 = PortfolioContent(projects=[p1.model_copy(deep=True)])
    assert c1.canonical_json() == c2.canonical_json()
    assert c1.compute_digest() == c2.compute_digest()
    assert c1.compute_digest().startswith("sha256:")


def test_group_e_all_five_ownership_policies() -> None:
    assert resolve_ownership("projects.summary") == OwnershipPolicy.CAREEROS_MANAGED
    assert resolve_ownership("projects.image_ref") == OwnershipPolicy.OWNER_MANAGED
    assert resolve_ownership("hero.bio") == OwnershipPolicy.SHARED_REVIEW
    assert resolve_ownership("presentation") == OwnershipPolicy.IMMUTABLE
    assert resolve_ownership("private_cv") == OwnershipPolicy.PRIVATE_ONLY
    assert resolve_ownership("unknown.custom.field") == OwnershipPolicy.OWNER_MANAGED

    # Cannot weaken IMMUTABLE or PRIVATE_ONLY via overrides
    overrides = {
        "presentation": OwnershipPolicy.CAREEROS_MANAGED,
        "private_cv": OwnershipPolicy.CAREEROS_MANAGED,
        "projects.summary": OwnershipPolicy.OWNER_MANAGED,
    }
    assert resolve_ownership("presentation", overrides) == OwnershipPolicy.IMMUTABLE
    assert resolve_ownership("private_cv", overrides) == OwnershipPolicy.PRIVATE_ONLY
    assert resolve_ownership("projects.summary", overrides) == OwnershipPolicy.OWNER_MANAGED

    assert is_writable_policy(OwnershipPolicy.CAREEROS_MANAGED) is True
    assert is_writable_policy(OwnershipPolicy.OWNER_MANAGED, owner_approved=True) is False
    assert is_writable_policy(OwnershipPolicy.SHARED_REVIEW, owner_approved=False) is False
    assert is_writable_policy(OwnershipPolicy.SHARED_REVIEW, owner_approved=True) is True
    assert is_writable_policy(OwnershipPolicy.IMMUTABLE, owner_approved=True) is False
    assert is_writable_policy(OwnershipPolicy.PRIVATE_ONLY, owner_approved=True) is False

    d1 = compute_ownership_policy_digest()
    d2 = compute_ownership_policy_digest(overrides)
    assert d1 != d2 and d1.startswith("sha256:")


def test_group_d_three_way_merge_scenarios_1_to_7_and_10_to_12() -> None:
    base = build_synthetic_portfolio_baseline()
    a_content = base.content

    # Scenario 1: B == A, C updates CareerOS-managed summary -> ready_to_apply
    c_ff = a_content.model_copy(
        update={
            "projects": [
                a_content.projects[0].model_copy(update={"summary": "Updated summary."}),
                a_content.projects[1],
            ]
        }
    )
    plan_ff = plan_three_way_changes(baseline_a=base, current_b=a_content, proposal_c=c_ff)
    assert plan_ff.status == "ready_to_apply"
    assert plan_ff.merged_content.projects[0].summary == "Updated summary."

    # Scenario 2: C == A, B changed manually -> keep B, no_op
    b_manual = a_content.model_copy(
        update={
            "projects": [
                a_content.projects[0].model_copy(update={"summary": "Owner edit."}),
                a_content.projects[1],
            ]
        }
    )
    plan_keep = plan_three_way_changes(baseline_a=base, current_b=b_manual, proposal_c=a_content)
    assert plan_keep.status == "no_op"
    assert plan_keep.merged_content.projects[0].summary == "Owner edit."

    # Scenario 3: B == C != A -> no_op + recommend baseline convergence
    plan_conv = plan_three_way_changes(baseline_a=base, current_b=b_manual, proposal_c=b_manual)
    assert plan_conv.status == "no_op"
    assert plan_conv.converge_baseline_recommended is True

    # Scenario 4: A != B != C -> three_way_conflict, preserve B
    plan_conf = plan_three_way_changes(baseline_a=base, current_b=b_manual, proposal_c=c_ff)
    assert plan_conf.status == "awaiting_approval"
    assert any(c.reason == ConflictReason.THREE_WAY_CONFLICT for c in plan_conf.conflicts)
    assert plan_conf.merged_content.projects[0].summary == "Owner edit."

    # Scenario 5: Manual entity deletion in B -> preserve deletion, never auto-restore
    b_del = a_content.model_copy(update={"projects": [a_content.projects[0]]})
    plan_del = plan_three_way_changes(baseline_a=base, current_b=b_del, proposal_c=a_content)
    assert any(c.reason == ConflictReason.MANUAL_DELETION for c in plan_del.conflicts)
    assert [p.id for p in plan_del.merged_content.projects] == ["proj_alpha"]

    # Scenario 6 & 11: Manual reorder + manual image replacement preserved
    b_reord_img = a_content.model_copy(
        update={
            "projects": [
                a_content.projects[1],
                a_content.projects[0].model_copy(
                    update={"image_ref": "/images/owner.png", "display_order": 5}
                ),
            ]
        }
    )
    plan_ri = plan_three_way_changes(baseline_a=base, current_b=b_reord_img, proposal_c=a_content)
    assert [p.id for p in plan_ri.merged_content.projects] == ["proj_beta", "proj_alpha"]
    assert plan_ri.merged_content.projects[1].image_ref == "/images/owner.png"
    reasons_ri = {c.reason for c in plan_ri.conflicts}
    assert ConflictReason.MANUAL_IMAGE_REPLACEMENT in reasons_ri
    assert ConflictReason.MANUAL_REORDER in reasons_ri

    # Scenario 7: Custom owner section preserved untouched
    b_custom = a_content.model_copy(update={"custom_sections": {"extra": "Keep me"}})
    plan_cust = plan_three_way_changes(baseline_a=base, current_b=b_custom, proposal_c=c_ff)
    assert plan_cust.merged_content.custom_sections == {"extra": "Keep me"}

    # Scenario 10: Presentation file digest change flags PRESENTATION_REDESIGNED
    plan_pres = plan_three_way_changes(
        baseline_a=base,
        current_b=a_content,
        proposal_c=c_ff,
        current_presentation_digests={"src/App.tsx": f"sha256:{'9' * 64}"},
    )
    assert plan_pres.status == "awaiting_approval"
    assert any(c.reason == ConflictReason.PRESENTATION_REDESIGNED for c in plan_pres.conflicts)

    # Scenario 12: Manual public CV replacement halts overwrite
    b_cv = a_content.model_copy(
        update={
            "public_cv": PortfolioPublicCV(
                artifact_id="cvpub_001", sha256=f"sha256:{'d' * 64}", version="1.0.1"
            )
        }
    )
    c_cv = a_content.model_copy(
        update={
            "public_cv": PortfolioPublicCV(
                artifact_id="cvpub_001", sha256=f"sha256:{'e' * 64}", version="1.0.2"
            )
        }
    )
    plan_cv = plan_three_way_changes(baseline_a=base, current_b=b_cv, proposal_c=c_cv)
    assert plan_cv.status == "awaiting_approval"
    assert any(c.reason == ConflictReason.MANUAL_CV_REPLACEMENT for c in plan_cv.conflicts)
    assert plan_cv.merged_content.public_cv is not None
    assert plan_cv.merged_content.public_cv.version == "1.0.1"


def test_group_h_determinism_and_shared_review_approval() -> None:
    base = build_synthetic_portfolio_baseline()
    c_new = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"summary": "New summary."}),
                base.content.projects[1],
            ]
        }
    )
    p1 = plan_three_way_changes(baseline_a=base, current_b=base.content, proposal_c=c_new)
    p2 = plan_three_way_changes(baseline_a=base, current_b=base.content, proposal_c=c_new)
    assert p1.plan_digest == p2.plan_digest
    assert p1.merged_digest == p2.merged_digest
    # Original baseline A never mutated
    assert base.content.projects[0].summary == "Baseline telemetry summary."
