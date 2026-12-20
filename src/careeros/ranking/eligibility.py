"""Privacy-first eligibility evaluation for project ranking (`MOD-05`)."""

from __future__ import annotations

from datetime import date

from careeros.errors import PrivacyViolationError
from careeros.knowledge.entities import ProjectRecord, RepositoryRecord, UserPreference
from careeros.knowledge.enums import PrivacyClassification, PublicationDestination
from careeros.knowledge.privacy import project_public_knowledge, record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.models import EligibilityDecision, RankingReasonCode


def _has_current_approval(
    snapshot: KnowledgeSnapshot,
    *,
    project: ProjectRecord,
    destination: PublicationDestination,
) -> bool:
    digest = record_content_digest(project)
    matching = [
        appr
        for appr in snapshot.approvals
        if (
            appr.target_id == project.id
            and appr.destination == destination
            and appr.target_digest == digest
        )
    ]
    if not matching:
        return False
    latest = max(matching, key=lambda a: (a.approved_at, a.id))
    return latest.decision == "approved"


def evaluate_project_eligibility(
    snapshot: KnowledgeSnapshot,
    *,
    destination: PublicationDestination = PublicationDestination.PUBLIC_PORTFOLIO,
    user_preference: UserPreference | None = None,
    blocked_repository_node_ids: frozenset[str] = frozenset(),
    evaluation_date: date | None = None,
) -> tuple[list[EligibilityDecision], list[ProjectRecord]]:
    """Evaluate public eligibility fail-closed without leaking private fields.

    Returns (all_decisions_sorted_by_id, eligible_projects_sorted_by_id).
    """
    excluded_ids: set[str] = set()
    if user_preference is not None:
        excluded_ids.update(user_preference.excluded_ids)

    repos_by_id: dict[str, RepositoryRecord] = {r.id: r for r in snapshot.repositories}

    approved_ids: set[str] = set()
    projection_failed = False
    try:
        projection = project_public_knowledge(
            snapshot,
            destination=destination,
            blocked_repository_node_ids=blocked_repository_node_ids,
            evaluation_date=evaluation_date,
        )
        approved_ids = {p.id for p in projection.projects}
    except PrivacyViolationError:
        projection_failed = True

    decisions: list[EligibilityDecision] = []
    eligible_projects: list[ProjectRecord] = []

    for proj in sorted(snapshot.projects, key=lambda p: p.id):
        reasons: list[RankingReasonCode] = []

        if proj.excluded or proj.id in excluded_ids:
            reasons.append(RankingReasonCode.EXCLUDED_BY_OWNER)

        if proj.archived or proj.status == "archived":
            reasons.append(RankingReasonCode.ARCHIVED_PROJECT)

        if proj.privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
            reasons.append(RankingReasonCode.BLOCKED_PRIVACY)

        repo_issue = False
        for repo_id in proj.repo_ids:
            repo = repos_by_id.get(repo_id)
            if repo is None:
                repo_issue = True
                continue
            if (
                repo.archived
                or repo.visibility != "public"
                or repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
                or repo.availability_status != "observed"
                or repo.last_commit_sha is None
                or repo.github_node_id in blocked_repository_node_ids
            ):
                repo_issue = True
        if repo_issue:
            reasons.append(RankingReasonCode.MISSING_OR_BLOCKED_REPO)

        if not _has_current_approval(snapshot, project=proj, destination=destination):
            reasons.append(RankingReasonCode.STALE_APPROVAL)

        if projection_failed or proj.id not in approved_ids:
            if not reasons:
                reasons.append(RankingReasonCode.BLOCKED_PRIVACY)

        if reasons:
            decisions.append(
                EligibilityDecision(
                    project_id=proj.id,
                    eligible=False,
                    reason_codes=reasons,
                    public_title=None,
                )
            )
        else:
            decisions.append(
                EligibilityDecision(
                    project_id=proj.id,
                    eligible=True,
                    reason_codes=[],
                    public_title=proj.title,
                )
            )
            eligible_projects.append(proj)

    return decisions, eligible_projects
