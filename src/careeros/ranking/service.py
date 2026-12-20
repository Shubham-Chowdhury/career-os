"""Orchestration service and synthetic demo for Project Ranking & Selection (`MOD-05`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from decimal import Decimal

from pydantic import ValidationError

from careeros.errors import PrivacyViolationError, RankingError
from careeros.knowledge.entities import (
    ApprovalRecord,
    EvidenceRecord,
    PersonalProfile,
    ProjectFeature,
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
from careeros.knowledge.privacy import project_public_knowledge, record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.eligibility import evaluate_project_eligibility
from careeros.ranking.features import extract_project_features
from careeros.ranking.models import (
    ProjectFeatureVector,
    ProjectScore,
    PublicFeaturedProject,
    PublicRankingProjection,
    RankingPolicy,
    RankingResult,
    ScoringWeights,
)
from careeros.ranking.scoring import score_project
from careeros.ranking.selection import select_featured_projects


def _effective_policy(
    policy: RankingPolicy | None,
    user_preference: UserPreference | None,
) -> RankingPolicy:
    if policy is not None:
        return policy
    if user_preference is None:
        return RankingPolicy()
    try:
        weights = ScoringWeights.from_user_preference(user_preference)
        return RankingPolicy(
            weights=weights,
            replacement_threshold_pp=Decimal(str(user_preference.replacement_threshold_pp)),
        )
    except ValidationError:
        raise RankingError("Invalid UserPreference ranking policy.") from None


def rank_and_select_projects(
    snapshot: KnowledgeSnapshot,
    *,
    policy: RankingPolicy | None = None,
    destination: PublicationDestination = PublicationDestination.PUBLIC_PORTFOLIO,
    user_preference: UserPreference | None = None,
    incumbent_featured_ids: tuple[str, ...] | list[str] = (),
    blocked_repository_node_ids: frozenset[str] = frozenset(),
    evaluation_time: datetime | None = None,
) -> RankingResult:
    """Run deterministic, privacy-first nine-dimensional ranking and featured selection."""
    active_policy = _effective_policy(policy, user_preference)
    eval_dt = evaluation_time or max(
        (p.updated_at for p in snapshot.projects),
        default=datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC),
    )

    eligibility_decisions, eligible_projects = evaluate_project_eligibility(
        snapshot,
        destination=destination,
        user_preference=user_preference,
        blocked_repository_node_ids=blocked_repository_node_ids,
        evaluation_date=eval_dt.date(),
    )

    vectors: dict[str, ProjectFeatureVector] = {}
    scores: dict[str, ProjectScore] = {}
    for proj in eligible_projects:
        fv = extract_project_features(
            proj,
            snapshot,
            max_evidence_per_project=active_policy.max_evidence_per_project,
            evaluation_time=eval_dt,
        )
        vectors[proj.id] = fv
        scores[proj.id] = score_project(fv, active_policy)

    pinned_ids: list[str] = []
    excluded_ids: set[str] = set()
    if user_preference is not None:
        pinned_ids.extend(user_preference.pinned_ids)
        excluded_ids.update(user_preference.excluded_ids)
    for proj in sorted(snapshot.projects, key=lambda p: p.id):
        if proj.pinned and proj.id not in pinned_ids:
            pinned_ids.append(proj.id)
        if proj.excluded:
            excluded_ids.add(proj.id)

    (
        eligible_ranked,
        selected_featured,
        retained_incumbents,
        added_ids,
        removed_ids,
        sim_assessments,
        selection_decisions,
        conflicts,
        conflict_blocked,
        incomplete,
    ) = select_featured_projects(
        eligibility_decisions=eligibility_decisions,
        vectors=vectors,
        scores=scores,
        policy=active_policy,
        pinned_ids=pinned_ids,
        excluded_ids=excluded_ids,
        incumbent_featured_ids=list(incumbent_featured_ids),
    )

    return RankingResult(
        snapshot_digest=snapshot.compute_digest(),
        policy_digest=active_policy.policy_digest(),
        destination=destination,
        evaluated_at=eval_dt,
        eligible_ranked_ids=eligible_ranked,
        selected_featured_ids=selected_featured,
        retained_incumbent_ids=retained_incumbents,
        added_project_ids=added_ids,
        removed_project_ids=removed_ids,
        scores=scores,
        eligibility_decisions=eligibility_decisions,
        similarity_assessments=sim_assessments,
        selection_decisions=selection_decisions,
        conflict_errors=conflicts,
        conflict_blocked=conflict_blocked,
        incomplete=incomplete,
    )


def build_public_ranking_projection(
    result: RankingResult,
    snapshot: KnowledgeSnapshot,
    *,
    policy_version: str = "2026.12.20",
    blocked_repository_node_ids: frozenset[str] = frozenset(),
) -> PublicRankingProjection:
    """Build strict allowlisted public projection from approved projects only."""
    public_destinations = {
        PublicationDestination.PUBLIC_PORTFOLIO,
        PublicationDestination.PUBLIC_CV,
    }
    if result.destination not in public_destinations or result.conflict_blocked:
        return PublicRankingProjection(
            destination=result.destination,
            evaluated_at=result.evaluated_at,
            policy_version=policy_version,
            status="blocked_conflict",
            featured_projects=[],
        )
    if result.incomplete or result.snapshot_digest != snapshot.compute_digest():
        return PublicRankingProjection(
            destination=result.destination,
            evaluated_at=result.evaluated_at,
            policy_version=policy_version,
            status="blocked_incomplete",
            featured_projects=[],
        )
    if len(set(result.selected_featured_ids)) != len(result.selected_featured_ids):
        return PublicRankingProjection(
            destination=result.destination,
            evaluated_at=result.evaluated_at,
            policy_version=policy_version,
            status="blocked_incomplete",
            featured_projects=[],
        )

    try:
        public_view = project_public_knowledge(
            snapshot,
            destination=result.destination,
            blocked_repository_node_ids=blocked_repository_node_ids,
            evaluation_date=result.evaluated_at.date(),
        )
    except PrivacyViolationError:
        return PublicRankingProjection(
            destination=result.destination,
            evaluated_at=result.evaluated_at,
            policy_version=policy_version,
            status="blocked_conflict",
            featured_projects=[],
        )

    approved_titles = {p.id: p.title for p in public_view.projects}
    sel_by_id = {d.project_id: d for d in result.selection_decisions}
    featured: list[PublicFeaturedProject] = []
    for pid in result.selected_featured_ids:
        title = approved_titles.get(pid)
        score = result.scores.get(pid)
        dec = sel_by_id.get(pid)
        if title is None or score is None or dec is None or not dec.selected:
            return PublicRankingProjection(
                destination=result.destination,
                evaluated_at=result.evaluated_at,
                policy_version=policy_version,
                status="blocked_incomplete",
                featured_projects=[],
            )
        featured.append(
            PublicFeaturedProject(
                project_id=pid,
                public_title=title,
                total_score=score.total_score,
                reason_codes=list(dec.reason_codes),
            )
        )

    return PublicRankingProjection(
        destination=result.destination,
        evaluated_at=result.evaluated_at,
        policy_version=policy_version,
        status="ready",
        featured_projects=featured,
    )


def _synth_digest(label: str) -> str:
    return f"sha256:{hashlib.sha256(label.encode('utf-8')).hexdigest()}"


def run_synthetic_ranking_demo() -> dict[str, object]:
    """Run an offline synthetic ranking demo covering all MOD-05 policy behaviors."""
    ts = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    profile = PersonalProfile(
        id="prof_demo01",
        full_name="Alex Synthetic",
        headline="Cloud Backend Engineer",
        career_goals=["Python Cloud API", "Distributed Telemetry"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    skill_py = SkillRecord(
        id="skill_py01",
        name="Python",
        category="language",
        evidence_ids=["ev_demo01", "ev_demo02", "ev_demo03", "ev_demo04", "ev_demo05"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )
    skill_go = SkillRecord(
        id="skill_go01",
        name="Go",
        category="language",
        evidence_ids=["ev_demo06"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=ts,
        updated_at=ts,
    )

    def _repo(rid: str, node: str, lang: str, vis: str = "public") -> RepositoryRecord:
        tier = (
            PrivacyClassification.PUBLIC_APPROVED
            if vis == "public"
            else PrivacyClassification.PRIVATE
        )
        return RepositoryRecord(
            id=rid,
            github_node_id=node,
            name=rid,
            visibility=vis,
            default_branch="main",
            last_commit_sha="a1b2c3d4e5f60718293a",
            languages={lang: 10_000},
            privacy_tier=tier,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        )

    def _ev(
        eid: str,
        node: str,
        *,
        tests: bool = True,
        ci: bool = True,
        readme: bool = True,
        share: int = 100,
    ) -> EvidenceRecord:
        return EvidenceRecord(
            id=eid,
            source_type=EvidenceSourceType.GITHUB_REPOSITORY,
            stable_source_id=node,
            source_digest=_synth_digest(eid),
            observed_at=ts,
            extraction_method="static_ast",
            verification_state=VerificationState.SOURCE_SUPPORTED,
            contribution_scope=ContributionScope.INDIVIDUAL_CONTRIBUTION,
            manifest_facts={
                "structural_signals": "multi_module,db_or_api,async_concurrency",
                "quality_configs": "linter,type_checker,formatter",
                "quality_checks_passed": "true",
                "usefulness_signals": "cli_entrypoint,library_utility",
                "has_tests": "true" if tests else "false",
                "has_ci": "true" if ci else "false",
                "has_readme": "true" if readme else "false",
                "readme_sections": "overview,setup,usage,architecture" if readme else "",
                "commit_span_days": "90",
                "has_releases": "true",
                "maintained": "true",
                "owner_commit_share_pct": str(share),
            },
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        )

    repos = [
        _repo("repo_d01", "R_kgDODemo01", "Python"),
        _repo("repo_d02", "R_kgDODemo02", "Python"),
        _repo("repo_d03", "R_kgDODemo03", "Python"),
        _repo("repo_d04", "R_kgDODemo04", "Python"),
        _repo("repo_d05", "R_kgDODemo05", "Go"),
        _repo("repo_d06", "R_kgDODemo06", "Go", vis="private"),
    ]
    evs = [
        _ev("ev_demo01", "R_kgDODemo01", tests=True, ci=True, readme=True, share=100),
        _ev("ev_demo02", "R_kgDODemo02", tests=True, ci=False, readme=True, share=80),
        _ev("ev_demo03", "R_kgDODemo03", tests=True, ci=True, readme=True, share=95),
        _ev("ev_demo04", "R_kgDODemo04", tests=False, ci=False, readme=False, share=50),
        _ev("ev_demo05", "R_kgDODemo04", tests=False, ci=False, readme=False, share=40),
        _ev("ev_demo06", "R_kgDODemo05", tests=True, ci=True, readme=True, share=100),
    ]
    projects = [
        ProjectRecord(
            id="proj_inc_keep",
            title="Incumbent Telemetry API",
            repo_ids=["repo_d01"],
            skill_ids=["skill_py01"],
            demo_url="https://example.invalid/demo1",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        ),
        ProjectRecord(
            id="proj_inc_drop",
            title="Older CLI Utility",
            repo_ids=["repo_d04"],
            skill_ids=["skill_py01"],
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        ),
        ProjectRecord(
            id="proj_dup_b",
            title="Duplicate Telemetry Mirror",
            repo_ids=["repo_d02"],
            skill_ids=["skill_py01"],
            group_id="grp_telemetry",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        ),
        ProjectRecord(
            id="proj_py_strong",
            title="Distributed Python Engine",
            repo_ids=["repo_d03"],
            skill_ids=["skill_py01"],
            group_id="grp_telemetry",
            demo_url="https://example.invalid/demo3",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        ),
        ProjectRecord(
            id="proj_go_win",
            title="Go Stream Router",
            repo_ids=["repo_d05"],
            skill_ids=["skill_go01"],
            demo_url="https://example.invalid/demo5",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        ),
        ProjectRecord(
            id="proj_priv_nopin",
            title="Secret Private Repo",
            repo_ids=["repo_d06"],
            pinned=False,
            privacy_tier=PrivacyClassification.PRIVATE,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        ),
    ]
    features = [
        ProjectFeature(
            id="feat_d01",
            project_id="proj_inc_keep",
            name="Async Ingestion",
            evidence_ids=["ev_demo01"],
            complexity_signal="async_concurrency",
            verified=True,
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=ts,
            updated_at=ts,
        )
    ]
    approvals = [
        ApprovalRecord(
            id=f"appr_d0{idx}",
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            target_id=proj.id,
            target_digest=record_content_digest(proj),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        )
        for idx, proj in enumerate(projects, start=1)
        if proj.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    ]
    snap = KnowledgeSnapshot(
        profiles=[profile],
        repositories=repos,
        projects=projects,
        project_features=features,
        skills=[skill_py, skill_go],
        evidence=evs,
        approvals=approvals,
    )
    policy = RankingPolicy(featured_limit=2, diversity_max_per_stack=2)
    res = rank_and_select_projects(
        snap,
        policy=policy,
        incumbent_featured_ids=["proj_inc_keep", "proj_inc_drop"],
        evaluation_time=ts,
    )

    # Scenario B: separate synthetic snapshot demonstrating private-pin conflict blocking
    conflict_snap = snap.model_copy(
        update={
            "projects": [
                p.model_copy(update={"pinned": True}) if p.id == "proj_priv_nopin" else p
                for p in projects
            ]
        }
    )
    res_conflict = rank_and_select_projects(
        conflict_snap,
        policy=policy,
        incumbent_featured_ids=["proj_inc_keep", "proj_inc_drop"],
        evaluation_time=ts,
    )
    pub_conflict = build_public_ranking_projection(res_conflict, conflict_snap)

    return {
        "status": "ok",
        "synthetic_demo": True,
        "advisory_only": res.advisory_only,
        "selected_featured_ids": res.selected_featured_ids,
        "retained_incumbent_ids": res.retained_incumbent_ids,
        "added_project_ids": res.added_project_ids,
        "removed_project_ids": res.removed_project_ids,
        "eligible_ranked_ids": res.eligible_ranked_ids,
        "scores": {k: v.total_score for k, v in res.scores.items()},
        "privacy_blocked_ids": [d.project_id for d in res.eligibility_decisions if not d.eligible],
        "duplicate_suppressed_ids": [
            s.suppressed_project_id
            for s in res.similarity_assessments
            if s.is_duplicate and s.suppressed_project_id is not None
        ],
        "conflict_scenario": {
            "conflict_blocked": res_conflict.conflict_blocked,
            "selected_featured_ids": res_conflict.selected_featured_ids,
            "public_projection": pub_conflict.model_dump(mode="json"),
        },
    }
