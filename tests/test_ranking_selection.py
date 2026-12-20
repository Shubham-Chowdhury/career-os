"""Tests for selection, tie-breaking, diversity, 5-pp replacement & determinism (H-O, S)."""

from __future__ import annotations

import hashlib
import random
from datetime import UTC, datetime, timedelta
from decimal import Decimal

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
    ScoringDimension,
)
from careeros.ranking.selection import select_featured_projects
from careeros.ranking.service import rank_and_select_projects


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

    _, sel_retain, ret, _, _, _, _, _ = select_featured_projects(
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
    assert sel_retain == ["proj_inc01"]
    assert ret == ["proj_inc01"]

    for ch_bp in [8500, 8501]:
        _, sel_rep, _, added, removed, _, decs, _ = select_featured_projects(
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
    _, sel_pin, _, _, _, _, _, _ = select_featured_projects(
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
    _, sel_vac, _, added_vac, rem_vac, _, decs_vac, _ = select_featured_projects(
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
    ranked_tie, _, _, _, _, _, _, _ = select_featured_projects(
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
    _, sel, _, _, _, _, decs, conflicts = select_featured_projects(
        eligibility_decisions=eligs,
        vectors=vecs,
        scores=scores,
        policy=pol,
        pinned_ids=["proj_py01", "proj_dup02", "proj_excl01"],
        excluded_ids={"proj_excl01"},
        incumbent_featured_ids=[],
    )
    assert sel == ["proj_py01", "proj_py02", "proj_unk01", "proj_unk02"]
    assert len(conflicts) == 2
    dec_map = {d.project_id: d for d in decs}
    assert RankingReasonCode.DUPLICATE_SUPPRESSED in dec_map["proj_dup02"].reason_codes
    assert RankingReasonCode.DIVERSITY_LIMIT in dec_map["proj_py03"].reason_codes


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
    before_digest = snap.content_digest()
    baseline = rank_and_select_projects(snap, evaluation_time=ts)
    assert snap.content_digest() == before_digest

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
