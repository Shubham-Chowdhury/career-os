"""Tests for selection, tie-breaking, diversity, 5-pp replacement & determinism (H-O, S)."""

from __future__ import annotations

import hashlib
import random
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from careeros.errors import RankingError
from careeros.knowledge.entities import (
    ApprovalRecord,
    EvidenceRecord,
    PersonalProfile,
    ProjectRecord,
    RepositoryRecord,
    SkillRecord,
    UserPreference,
)
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.models import (
    DEFAULT_SCORING_WEIGHTS,
    DimensionAssessment,
    EligibilityDecision,
    EvidenceConfidence,
    ProjectFeatureVector,
    ProjectScore,
    RankingPolicy,
    RankingReasonCode,
)
from careeros.ranking.selection import select_featured_projects
from careeros.ranking.service import (
    build_public_ranking_projection,
    rank_and_select_projects,
)


def _make_score(pid: str, total_bp: int, rel_score: int = 50) -> ProjectScore:
    # Build exact 9-dimension score summing to total_bp using documentation as remainder carrier
    dims: list[DimensionAssessment] = []
    remaining_bp = total_bp
    ordered = list(DEFAULT_SCORING_WEIGHTS.items())
    for idx, (dim, w) in enumerate(ordered):
        if idx < len(ordered) - 1:
            norm = min(100, remaining_bp // w) if w > 0 else 0
            bp = norm * w
            remaining_bp -= bp
        else:
            norm = min(100, max(0, remaining_bp // w))
            bp = remaining_bp
        dims.append(
            DimensionAssessment(
                dimension=dim,
                normalised_score=norm,
                weight=w,
                weighted_contribution_bp=bp,
                weighted_contribution=bp / 100.0,
                confidence=EvidenceConfidence.VERIFIED,
                reason_code="SYNTH",
            )
        )
    return ProjectScore(
        project_id=pid,
        total_score_bp=total_bp,
        total_score=total_bp / 100.0,
        career_relevance_score=rel_score,
        dimensions=dims,
        evidence_completeness=1.0,
    )


def _fv(
    pid: str,
    *,
    stack: str | None = "python",
    group_id: str | None = None,
    days_ago: int = 0,
    readme_tokens: list[str] | None = None,
) -> ProjectFeatureVector:
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC) - timedelta(days=days_ago)
    return ProjectFeatureVector(
        project_id=pid,
        updated_at=ts,
        group_id=group_id,
        primary_stack=stack,
        readme_tokens=readme_tokens or [],
        evidence_completeness=1.0,
    )


def test_group_h_l_m_replacement_boundaries_tie_breaking_and_vacant_slots() -> None:
    # 80.00 vs 84.99 -> retain; 80.00 vs 85.00 -> replace; 80.00 vs 85.01 -> replace
    pol = RankingPolicy(featured_limit=1, replacement_threshold_pp=Decimal("5.00"))
    eligs = [
        EligibilityDecision(project_id="proj_inc01", eligible=True, public_title="Inc"),
        EligibilityDecision(project_id="proj_ch01", eligible=True, public_title="Ch"),
    ]
    vecs = {"proj_inc01": _fv("proj_inc01"), "proj_ch01": _fv("proj_ch01")}

    _, sel_retain, ret, _, _, _, _, _, cb, inc_b = select_featured_projects(
        eligibility_decisions=eligs,
        vectors=vecs,
        scores={
            "proj_inc01": _make_score("proj_inc01", 8000),
            "proj_ch01": _make_score("proj_ch01", 8499),
        },
        policy=pol,
        pinned_ids=[],
        excluded_ids=set(),
        incumbent_featured_ids=["proj_inc01"],
    )
    assert cb is False and inc_b is False
    assert sel_retain == ["proj_inc01"]
    assert ret == ["proj_inc01"]

    for ch_bp in [8500, 8501]:
        _, sel_rep, _, added, removed, _, decs, _, _, _ = select_featured_projects(
            eligibility_decisions=eligs,
            vectors=vecs,
            scores={
                "proj_inc01": _make_score("proj_inc01", 8000),
                "proj_ch01": _make_score("proj_ch01", ch_bp),
            },
            policy=pol,
            pinned_ids=[],
            excluded_ids=set(),
            incumbent_featured_ids=["proj_inc01"],
        )
        assert sel_rep == ["proj_ch01"]
        assert added == ["proj_ch01"]
        assert removed == ["proj_inc01"]
        dec_map = {d.project_id: d for d in decs}
        assert dec_map["proj_inc01"].role == "replaced_out"

    # Pinned incumbent is never displaced by higher challenger score
    _, sel_pin, _, _, _, _, _, _, _, _ = select_featured_projects(
        eligibility_decisions=eligs,
        vectors=vecs,
        scores={
            "proj_inc01": _make_score("proj_inc01", 5000),
            "proj_ch01": _make_score("proj_ch01", 9500),
        },
        policy=pol,
        pinned_ids=["proj_inc01"],
        excluded_ids=set(),
        incumbent_featured_ids=["proj_inc01"],
    )
    assert sel_pin == ["proj_inc01"]

    # Ineligible incumbent removed & vacant slot filled without 5-pp margin
    eligs_vac = [
        EligibilityDecision(
            project_id="proj_inc01",
            eligible=False,
            reason_codes=[RankingReasonCode.BLOCKED_PRIVACY],
        ),
        EligibilityDecision(project_id="proj_ch01", eligible=True, public_title="Ch"),
    ]
    _, sel_vac, _, added_vac, rem_vac, _, decs_vac, _, _, _ = select_featured_projects(
        eligibility_decisions=eligs_vac,
        vectors={"proj_ch01": _fv("proj_ch01")},
        scores={"proj_ch01": _make_score("proj_ch01", 4000)},
        policy=pol,
        pinned_ids=[],
        excluded_ids=set(),
        incumbent_featured_ids=["proj_inc01"],
    )
    assert sel_vac == ["proj_ch01"]
    assert added_vac == ["proj_ch01"]
    assert rem_vac == ["proj_inc01"]
    assert any(
        d.project_id == "proj_inc01"
        and RankingReasonCode.INELIGIBLE_INCUMBENT_REMOVED in d.reason_codes
        for d in decs_vac
    )

    # Tie-breaking: career_relevance -> updated_at -> lexicographical id
    eligs_tie = [
        EligibilityDecision(project_id="proj_t03", eligible=True, public_title="T3"),
        EligibilityDecision(project_id="proj_t02", eligible=True, public_title="T2"),
        EligibilityDecision(project_id="proj_t01", eligible=True, public_title="T1"),
    ]
    vecs_tie = {
        "proj_t03": _fv("proj_t03", days_ago=0),
        "proj_t02": _fv("proj_t02", days_ago=2),
        "proj_t01": _fv("proj_t01", days_ago=2),
    }
    scores_tie = {
        "proj_t03": _make_score("proj_t03", 7000, rel_score=80),
        "proj_t02": _make_score("proj_t02", 7000, rel_score=60),
        "proj_t01": _make_score("proj_t01", 7000, rel_score=60),
    }
    ranked_tie, _, _, _, _, _, _, _, _, _ = select_featured_projects(
        eligibility_decisions=eligs_tie,
        vectors=vecs_tie,
        scores=scores_tie,
        policy=RankingPolicy(featured_limit=3),
        pinned_ids=[],
        excluded_ids=set(),
        incumbent_featured_ids=[],
    )
    assert ranked_tie == ["proj_t03", "proj_t01", "proj_t02"]


def test_group_i_j_k_diversity_duplicates_unknown_stack_and_conflicts() -> None:
    pol = RankingPolicy(featured_limit=4, diversity_max_per_stack=2)
    ids = ["proj_py01", "proj_py02", "proj_py03", "proj_unk01", "proj_unk02", "proj_dup02"]
    eligs = [EligibilityDecision(project_id=pid, eligible=True, public_title=pid) for pid in ids]
    vecs = {
        "proj_py01": _fv("proj_py01", stack="python", group_id="grp_a"),
        "proj_py02": _fv("proj_py02", stack="python"),
        "proj_py03": _fv("proj_py03", stack="python"),
        # Unknown stacks (None) must NOT be collapsed into one diversity bucket
        "proj_unk01": _fv("proj_unk01", stack=None),
        "proj_unk02": _fv("proj_unk02", stack=None),
        "proj_dup02": _fv("proj_dup02", stack="go", group_id="grp_a"),
    }
    scores = {
        "proj_py01": _make_score("proj_py01", 9000),
        "proj_py02": _make_score("proj_py02", 8500),
        "proj_py03": _make_score("proj_py03", 8000),
        "proj_unk01": _make_score("proj_unk01", 7000),
        "proj_unk02": _make_score("proj_unk02", 6500),
        "proj_dup02": _make_score("proj_dup02", 7500),
    }
    # R-003: Conflicts block selection explicitly rather than silently dropping pins
    _, sel_conf, _, _, _, _, decs_conf, conflicts, c_blocked, _ = select_featured_projects(
        eligibility_decisions=eligs,
        vectors=vecs,
        scores=scores,
        policy=pol,
        pinned_ids=["proj_py01", "proj_dup02", "proj_excl01"],
        excluded_ids={"proj_excl01"},
        incumbent_featured_ids=[],
    )
    assert c_blocked is True
    assert sel_conf == []
    assert len(conflicts) == 2
    assert any(RankingReasonCode.CONFLICTING_PREFERENCE in d.reason_codes for d in decs_conf)

    # Without conflicts: diversity + duplicate suppression enforced cleanly
    _, sel, _, _, _, _, decs, conflicts_ok, c_blocked_ok, _ = select_featured_projects(
        eligibility_decisions=eligs,
        vectors=vecs,
        scores=scores,
        policy=pol,
        pinned_ids=["proj_py01"],
        excluded_ids=set(),
        incumbent_featured_ids=[],
    )
    assert c_blocked_ok is False
    assert conflicts_ok == []
    assert sel == ["proj_py01", "proj_py02", "proj_unk01", "proj_unk02"]
    dec_map = {d.project_id: d for d in decs}
    assert RankingReasonCode.DUPLICATE_SUPPRESSED in dec_map["proj_dup02"].reason_codes
    assert RankingReasonCode.DIVERSITY_LIMIT in dec_map["proj_py03"].reason_codes

    # R-001 & R-002: 3 Python incumbents with max=2 reconciled BEFORE hysteresis;
    # challenger blocked vs lowest-ranked victim (Go) allowed vs same-stack victim (Python)
    eligs_inc = [
        EligibilityDecision(project_id=pid, eligible=True, public_title=pid)
        for pid in ["proj_pya01", "proj_pyb01", "proj_pyc01", "proj_go001", "proj_pych1"]
    ]
    vecs_inc = {
        "proj_pya01": _fv("proj_pya01", stack="python"),
        "proj_pyb01": _fv("proj_pyb01", stack="python"),
        "proj_pyc01": _fv("proj_pyc01", stack="python"),
        "proj_go001": _fv("proj_go001", stack="go"),
        "proj_pych1": _fv("proj_pych1", stack="python"),
    }
    scores_inc = {
        "proj_pya01": _make_score("proj_pya01", 8000),
        "proj_pyb01": _make_score("proj_pyb01", 7500),
        "proj_pyc01": _make_score("proj_pyc01", 7000),
        "proj_go001": _make_score("proj_go001", 7200),
        "proj_pych1": _make_score("proj_pych1", 9000),
    }
    _, sel_r1, _, _, _, _, decs_r1, _, _, _ = select_featured_projects(
        eligibility_decisions=eligs_inc,
        vectors=vecs_inc,
        scores=scores_inc,
        policy=RankingPolicy(featured_limit=3, diversity_max_per_stack=2),
        pinned_ids=[],
        excluded_ids=set(),
        incumbent_featured_ids=["proj_pya01", "proj_pyb01", "proj_pyc01", "proj_go001"],
    )
    # pyc01 dropped for stack diversity (not replaced_higher_score); pych1 replaces pyb01 (90>=75+5)
    assert sel_r1 == ["proj_pych1", "proj_pya01", "proj_go001"]
    r1_map = {d.project_id: d for d in decs_r1}
    assert RankingReasonCode.DIVERSITY_LIMIT in r1_map["proj_pyc01"].reason_codes
    assert RankingReasonCode.REPLACED_HIGHER_SCORE not in r1_map["proj_pyc01"].reason_codes


def test_group_n_o_s_shuffle_determinism_immutability_and_empty_snapshot() -> None:
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    empty_res = rank_and_select_projects(KnowledgeSnapshot(), evaluation_time=ts)
    assert empty_res.selected_featured_ids == []
    assert empty_res.eligible_ranked_ids == []

    # Build multi-project snapshot and verify shuffled input order produces identical output
    repos = []
    evs = []
    projects = []
    approvals = []
    for idx in range(1, 6):
        node = f"R_kgDOShuf0{idx}"
        rid = f"repo_shuf0{idx}"
        pid = f"proj_shuf0{idx}"
        eid = f"ev_shuf0{idx}"
        repos.append(
            RepositoryRecord(
                id=rid,
                github_node_id=node,
                name=rid,
                visibility="public",
                default_branch="main",
                last_commit_sha=f"{idx:040x}",
                languages={"Python": 1000 * idx},
                privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
                provenance=ProvenanceSource.GITHUB_API,
                created_at=ts,
                updated_at=ts,
            )
        )
        evs.append(
            EvidenceRecord(
                id=eid,
                source_type=EvidenceSourceType.GITHUB_REPOSITORY,
                stable_source_id=node,
                source_digest=f"sha256:{hashlib.sha256(eid.encode()).hexdigest()}",
                observed_at=ts,
                extraction_method="static_ast",
                verification_state=VerificationState.SOURCE_SUPPORTED,
                contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
                manifest_facts={"has_tests": "true" if idx % 2 == 0 else "false"},
                privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
                provenance=ProvenanceSource.GITHUB_API,
                created_at=ts,
                updated_at=ts,
            )
        )
        proj = ProjectRecord(
            id=pid,
            title=f"Shuffle Project {idx}",
            repo_ids=[rid],
            skill_ids=["skill_shuf01"],
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        )
        projects.append(proj)
        approvals.append(
            ApprovalRecord(
                id=f"appr_shuf0{idx}",
                destination=PublicationDestination.PUBLIC_PORTFOLIO,
                target_id=pid,
                target_digest=record_content_digest(proj),
                decision="approved",
                approved_at=ts,
                approver="owner",
                privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
                provenance=ProvenanceSource.OWNER_MANUAL,
                created_at=ts,
                updated_at=ts,
            )
        )

    snap = KnowledgeSnapshot(
        profiles=[
            PersonalProfile(
                id="prof_shuf01",
                full_name="Alex Synthetic",
                headline="Engineer",
                career_goals=["Python"],
                privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
                provenance=ProvenanceSource.OWNER_MANUAL,
                created_at=ts,
                updated_at=ts,
            )
        ],
        repositories=repos,
        projects=projects,
        skills=[
            SkillRecord(
                id="skill_shuf01",
                name="Python",
                category="language",
                evidence_ids=[e.id for e in evs],
                privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
                provenance=ProvenanceSource.GITHUB_API,
                created_at=ts,
                updated_at=ts,
            )
        ],
        evidence=evs,
        approvals=approvals,
    )
    before_digest = snap.compute_digest()
    baseline = rank_and_select_projects(snap, evaluation_time=ts)
    assert snap.compute_digest() == before_digest

    rng = random.Random(42)
    for _ in range(5):
        shuffled = snap.model_copy(
            update={
                "projects": rng.sample(projects, len(projects)),
                "repositories": rng.sample(repos, len(repos)),
                "evidence": rng.sample(evs, len(evs)),
                "approvals": rng.sample(approvals, len(approvals)),
            }
        )
        res = rank_and_select_projects(shuffled, evaluation_time=ts)
        assert res.selected_featured_ids == baseline.selected_featured_ids
        assert res.eligible_ranked_ids == baseline.eligible_ranked_ids

    # UserPreference integration
    pref = UserPreference(
        id="pref_shuf01",
        scoring_weights={k.value: v for k, v in DEFAULT_SCORING_WEIGHTS.items()},
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    res_pref = rank_and_select_projects(snap, user_preference=pref, evaluation_time=ts)
    assert res_pref.selected_featured_ids == baseline.selected_featured_ids

    # R-004 & R-009: PublicRankingProjection allowlist + sanitized RankingError
    pub_proj = build_public_ranking_projection(res_pref, snap)
    assert pub_proj.status == "ready"
    assert [p.project_id for p in pub_proj.featured_projects] == res_pref.selected_featured_ids
    assert "snapshot_digest" not in pub_proj.model_dump_json()

    blocked_res = res_pref.model_copy(
        update={"conflict_blocked": True, "selected_featured_ids": []}
    )
    pub_blocked = build_public_ranking_projection(blocked_res, snap)
    assert pub_blocked.status == "blocked_conflict"
    assert pub_blocked.featured_projects == []

    inc_res = res_pref.model_copy(update={"incomplete": True, "selected_featured_ids": []})
    assert build_public_ranking_projection(inc_res, snap).status == "blocked_incomplete"

    bad_pref = pref.model_copy(
        update={
            "scoring_weights": {"CANARY_SECRET_PREF_999": 100},
        }
    )
    with pytest.raises(RankingError) as exc_pref:
        rank_and_select_projects(snap, user_preference=bad_pref, evaluation_time=ts)
    assert "CANARY_SECRET_PREF_999" not in exc_pref.value.message


def test_r010_pins_before_incumbents_and_r011_stale_projection_rejection() -> None:
    # R-010: Python A, Python B, Go A incumbents + new pinned Python C (weaker score)
    # with featured_limit=3, diversity_max_per_stack=2 -> Python C enters, Python A stays,
    # Python B dropped by DIVERSITY_LIMIT (not REPLACED_HIGHER_SCORE).
    eligs = [
        EligibilityDecision(project_id=pid, eligible=True, public_title=pid)
        for pid in ["proj_pya01", "proj_pyb01", "proj_goa01", "proj_pyc01"]
    ]
    vecs = {
        "proj_pya01": _fv("proj_pya01", stack="python"),
        "proj_pyb01": _fv("proj_pyb01", stack="python"),
        "proj_goa01": _fv("proj_goa01", stack="go"),
        "proj_pyc01": _fv("proj_pyc01", stack="python"),
    }
    scores = {
        "proj_pya01": _make_score("proj_pya01", 9000),
        "proj_pyb01": _make_score("proj_pyb01", 8500),
        "proj_goa01": _make_score("proj_goa01", 8000),
        "proj_pyc01": _make_score("proj_pyc01", 4000),
    }
    _, sel, _, _, _, _, decs, _, c_blocked, _ = select_featured_projects(
        eligibility_decisions=eligs,
        vectors=vecs,
        scores=scores,
        policy=RankingPolicy(featured_limit=3, diversity_max_per_stack=2),
        pinned_ids=["proj_pyc01"],
        excluded_ids=set(),
        incumbent_featured_ids=["proj_pya01", "proj_pyb01", "proj_goa01"],
    )
    assert c_blocked is False
    assert sel == ["proj_pyc01", "proj_pya01", "proj_goa01"]
    dmap = {d.project_id: d for d in decs}
    assert RankingReasonCode.DIVERSITY_LIMIT in dmap["proj_pyb01"].reason_codes
    assert RankingReasonCode.REPLACED_HIGHER_SCORE not in dmap["proj_pyc01"].reason_codes

    # R-011: Stale snapshot, private destination, duplicate IDs, missing score, bad decision
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    repo = RepositoryRecord(
        id="repo_r1101",
        github_node_id="R_kgDOR1101",
        name="r11-repo",
        visibility="public",
        default_branch="main",
        last_commit_sha="a" * 40,
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    proj = ProjectRecord(
        id="proj_r1101",
        title="R11 Public App",
        repo_ids=["repo_r1101"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    appr = ApprovalRecord(
        id="appr_r1101",
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        target_id="proj_r1101",
        target_digest=record_content_digest(proj),
        decision="approved",
        approved_at=ts,
        approver="owner",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    snap = KnowledgeSnapshot(repositories=[repo], projects=[proj], approvals=[appr])
    res = rank_and_select_projects(snap, evaluation_time=ts)
    assert build_public_ranking_projection(res, snap).status == "ready"

    # Modified snapshot after ranking -> rejected as blocked_incomplete
    mutated = snap.model_copy(
        update={"projects": [proj.model_copy(update={"summary": "Changed after ranking"})]}
    )
    assert build_public_ranking_projection(res, mutated).status == "blocked_incomplete"

    # Private destination -> blocked_conflict
    priv_res = res.model_copy(update={"destination": PublicationDestination.PRIVATE_CV})
    assert build_public_ranking_projection(priv_res, snap).status == "blocked_conflict"

    # Duplicate selected IDs -> blocked_incomplete
    dup_res = res.model_copy(update={"selected_featured_ids": ["proj_r1101", "proj_r1101"]})
    assert build_public_ranking_projection(dup_res, snap).status == "blocked_incomplete"

    # Missing score -> blocked_incomplete
    noscore_res = res.model_copy(update={"scores": {}})
    assert build_public_ranking_projection(noscore_res, snap).status == "blocked_incomplete"

    # Newly blocked repository after ranking -> blocked_incomplete (authorization missing)
    blocked_proj = build_public_ranking_projection(
        res, snap, blocked_repository_node_ids=frozenset({"R_kgDOR1101"})
    )
    assert blocked_proj.status == "blocked_incomplete"
    assert blocked_proj.featured_projects == []

    # Revoked approval -> blocked_incomplete
    revoked_snap = snap.model_copy(
        update={
            "approvals": [appr.model_copy(update={"decision": "rejected"})],
        }
    )
    assert build_public_ranking_projection(res, revoked_snap).status == "blocked_incomplete"

    # Capacity-only removal with distinct stacks and no pins -> CAPACITY_LIMIT (no PINNED_BY_OWNER)
    eligs_cap = [
        EligibilityDecision(project_id=pid, eligible=True, public_title=pid)
        for pid in ["proj_c01", "proj_c02", "proj_c03"]
    ]
    vecs_cap = {
        "proj_c01": _fv("proj_c01", stack="python"),
        "proj_c02": _fv("proj_c02", stack="go"),
        "proj_c03": _fv("proj_c03", stack="rust"),
    }
    scores_cap = {
        "proj_c01": _make_score("proj_c01", 9000),
        "proj_c02": _make_score("proj_c02", 8000),
        "proj_c03": _make_score("proj_c03", 7000),
    }
    _, sel_cap, _, _, _, _, decs_cap, _, _, _ = select_featured_projects(
        eligibility_decisions=eligs_cap,
        vectors=vecs_cap,
        scores=scores_cap,
        policy=RankingPolicy(featured_limit=2, diversity_max_per_stack=2),
        pinned_ids=[],
        excluded_ids=set(),
        incumbent_featured_ids=["proj_c01", "proj_c02", "proj_c03"],
    )
    assert sel_cap == ["proj_c01", "proj_c02"]
    cmap = {d.project_id: d for d in decs_cap}
    assert RankingReasonCode.CAPACITY_LIMIT in cmap["proj_c03"].reason_codes
    assert RankingReasonCode.PINNED_BY_OWNER not in cmap["proj_c03"].reason_codes
    assert RankingReasonCode.REPLACED_HIGHER_SCORE not in cmap["proj_c03"].reason_codes

    # Actual owner-pin displacement on distinct stacks -> PINNED_BY_OWNER (no REPLACED_HIGHER_SCORE)
    _, sel_pin_cap, _, _, _, _, decs_pin_cap, _, _, _ = select_featured_projects(
        eligibility_decisions=eligs_cap,
        vectors=vecs_cap,
        scores=scores_cap,
        policy=RankingPolicy(featured_limit=2, diversity_max_per_stack=2),
        pinned_ids=["proj_c03"],
        excluded_ids=set(),
        incumbent_featured_ids=["proj_c01", "proj_c02"],
    )
    assert sel_pin_cap == ["proj_c03", "proj_c01"]
    pmap = {d.project_id: d for d in decs_pin_cap}
    assert RankingReasonCode.PINNED_BY_OWNER in pmap["proj_c02"].reason_codes
    assert RankingReasonCode.REPLACED_HIGHER_SCORE not in pmap["proj_c02"].reason_codes
