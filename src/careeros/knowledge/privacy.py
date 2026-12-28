"""Privacy-by-default public projection and explicit approval enforcement."""

import hashlib
import json
from datetime import date

from pydantic import Field

from careeros.errors import PrivacyViolationError
from careeros.knowledge.education_dates import education_date_iso
from careeros.knowledge.enums import (
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import SCHEMA_VERSION, StrictBaseModel, SupportedSchemaVersion

_DISALLOWED_CLAIM_STATES = frozenset({VerificationState.DISPUTED, VerificationState.REVOKED})


class PublicProjectView(StrictBaseModel):
    """Allowlisted public projection of a project."""

    id: str
    title: str
    summary: str | None = None
    demo_url: str | None = None
    public_repo_urls: list[str] = Field(default_factory=list)
    skills: list[str] = Field(default_factory=list)


class PublicSkillView(StrictBaseModel):
    """Allowlisted public projection of a skill."""

    id: str
    name: str
    category: str


class PublicCertificationView(StrictBaseModel):
    """Allowlisted public projection of a verified certification."""

    id: str
    title: str
    issuer: str
    issue_date: str
    verification_url: str | None = None


class PublicEducationView(StrictBaseModel):
    """Allowlisted public projection of education (excludes academic_id and gpa)."""

    id: str
    institution: str
    degree: str
    start_date: str
    end_date: str | None = None


class PublicClaimView(StrictBaseModel):
    """Allowlisted public projection of a grounded claim."""

    id: str
    entity_id: str
    text: str


class PublicProjection(StrictBaseModel):
    """Public-facing output built strictly from an empty allowlisted object."""

    schema_version: SupportedSchemaVersion = SCHEMA_VERSION
    destination: PublicationDestination
    headline: str | None = None
    public_links: dict[str, str] = Field(default_factory=dict)
    projects: list[PublicProjectView] = Field(default_factory=list)
    skills: list[PublicSkillView] = Field(default_factory=list)
    certifications: list[PublicCertificationView] = Field(default_factory=list)
    educations: list[PublicEducationView] = Field(default_factory=list)
    claims: list[PublicClaimView] = Field(default_factory=list)


def record_content_digest(record: StrictBaseModel) -> str:
    """Compute a deterministic SHA-256 digest of a record's content for approval binding."""
    payload = record.model_dump(mode="json")
    payload.pop("record_revision", None)
    payload.pop("updated_at", None)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _is_public_eligible(tier: PrivacyClassification, archived: bool) -> bool:
    if archived:
        return False
    return tier == PrivacyClassification.PUBLIC_APPROVED


def _has_valid_approval(
    snapshot: KnowledgeSnapshot,
    *,
    target_id: str,
    target_digest: str,
    destination: PublicationDestination,
) -> bool:
    matching = [
        appr
        for appr in snapshot.approvals
        if (
            appr.target_id == target_id
            and appr.destination == destination
            and appr.target_digest == target_digest
        )
    ]
    if not matching:
        return False
    latest = max(matching, key=lambda a: (a.approved_at, a.id))
    return latest.decision == "approved"


def project_public_knowledge(
    snapshot: KnowledgeSnapshot,
    *,
    destination: PublicationDestination = PublicationDestination.PUBLIC_PORTFOLIO,
    blocked_repository_node_ids: frozenset[str] = frozenset(),
    evaluation_date: date | None = None,
) -> PublicProjection:
    """Build an allowlisted public projection from an empty object.

    Never serialises private records and attempts redaction afterwards.
    Enforces PUBLIC_APPROVED classification, destination-scoped non-stale approvals,
    and rejects unresolved privacy conflicts.
    """
    if destination == PublicationDestination.PRIVATE_CV:
        raise PrivacyViolationError("project_public_knowledge only supports public destinations.")

    repos_by_id = {r.id: r for r in snapshot.repositories}
    skills_by_id = {s.id: s for s in snapshot.skills}
    blocked_repos = {
        repo.id
        for repo in snapshot.repositories
        if repo.archived
        or repo.visibility != "public"
        or repo.last_commit_sha is None
        or repo.availability_status != "observed"
        or repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
        or repo.github_node_id in blocked_repository_node_ids
    }
    blocked_sources = (
        blocked_repository_node_ids
        | {repo.github_node_id for repo in snapshot.repositories if repo.id in blocked_repos}
        | blocked_repos
    )
    blocked_evidence = {
        evidence.id
        for evidence in snapshot.evidence
        if evidence.stable_source_id in blocked_sources
        or not evidence.is_current
        or evidence.verification_state in _DISALLOWED_CLAIM_STATES
    }
    blocked_projects = {
        project.id for project in snapshot.projects if blocked_repos.intersection(project.repo_ids)
    }
    blocked_skills = {
        skill.id for skill in snapshot.skills if blocked_evidence.intersection(skill.evidence_ids)
    }

    headline: str | None = None
    public_links: dict[str, str] = {}
    for prof in snapshot.profiles:
        if not _is_public_eligible(prof.privacy_tier, prof.archived):
            continue
        if _has_valid_approval(
            snapshot,
            target_id=prof.id,
            target_digest=record_content_digest(prof),
            destination=destination,
        ):
            headline = prof.headline
            public_links = dict(prof.links)

    public_projects: list[PublicProjectView] = []
    ordered_projects = sorted(
        snapshot.projects,
        key=lambda p: (p.display_order is None, p.display_order or 0, p.id),
    )
    for proj in ordered_projects:
        if proj.privacy_tier == PrivacyClassification.PUBLIC_APPROVED and proj.excluded:
            raise PrivacyViolationError(
                f"Privacy conflict: Project '{proj.id}' is both PUBLIC_APPROVED and excluded."
            )
        if proj.id in blocked_projects:
            continue
        if not _is_public_eligible(proj.privacy_tier, proj.archived) or proj.excluded:
            continue
        if not _has_valid_approval(
            snapshot,
            target_id=proj.id,
            target_digest=record_content_digest(proj),
            destination=destination,
        ):
            continue

        repo_urls: list[str] = []
        for repo_id in proj.repo_ids:
            repo = repos_by_id[repo_id]
            if (
                not repo.archived
                and repo.visibility == "public"
                and repo.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                and repo.url
            ):
                repo_urls.append(repo.url)

        proj_skills = [
            skills_by_id[sid].name
            for sid in proj.skill_ids
            if (
                sid not in blocked_skills
                and _is_public_eligible(skills_by_id[sid].privacy_tier, skills_by_id[sid].archived)
                and _has_valid_approval(
                    snapshot,
                    target_id=sid,
                    target_digest=record_content_digest(skills_by_id[sid]),
                    destination=destination,
                )
            )
        ]

        public_projects.append(
            PublicProjectView(
                id=proj.id,
                title=proj.title,
                summary=proj.summary,
                demo_url=proj.demo_url,
                public_repo_urls=repo_urls,
                skills=proj_skills,
            )
        )

    public_skills: list[PublicSkillView] = [
        PublicSkillView(id=s.id, name=s.name, category=s.category)
        for s in sorted(snapshot.skills, key=lambda item: item.id)
        if (
            s.id not in blocked_skills
            and _is_public_eligible(s.privacy_tier, s.archived)
            and _has_valid_approval(
                snapshot,
                target_id=s.id,
                target_digest=record_content_digest(s),
                destination=destination,
            )
        )
    ]

    public_certs: list[PublicCertificationView] = []
    for cert in sorted(snapshot.certifications, key=lambda item: item.id):
        if not _is_public_eligible(cert.privacy_tier, cert.archived):
            continue
        if cert.verification_state in _DISALLOWED_CLAIM_STATES:
            continue
        if cert.superseded_by is not None:
            continue
        if (
            evaluation_date is not None
            and cert.expiry_date is not None
            and cert.expiry_date <= evaluation_date
        ):
            continue
        if not _has_valid_approval(
            snapshot,
            target_id=cert.id,
            target_digest=record_content_digest(cert),
            destination=destination,
        ):
            continue
        public_certs.append(
            PublicCertificationView(
                id=cert.id,
                title=cert.title,
                issuer=cert.issuer,
                issue_date=cert.issue_date.isoformat(),
                verification_url=cert.verification_url,
            )
        )

    public_edu: list[PublicEducationView] = []
    for edu in sorted(snapshot.educations, key=lambda item: item.id):
        if not _is_public_eligible(edu.privacy_tier, edu.archived):
            continue
        if not _has_valid_approval(
            snapshot,
            target_id=edu.id,
            target_digest=record_content_digest(edu),
            destination=destination,
        ):
            continue
        public_edu.append(
            PublicEducationView(
                id=edu.id,
                institution=edu.institution,
                degree=edu.degree,
                start_date=education_date_iso(edu.start_date),
                end_date=education_date_iso(edu.end_date) if edu.end_date else None,
            )
        )

    public_claims: list[PublicClaimView] = []
    for claim in sorted(snapshot.claims, key=lambda item: item.id):
        if (
            claim.entity_id in blocked_projects | blocked_repos | blocked_skills
            or blocked_evidence.intersection(claim.evidence_ids)
        ):
            continue
        if not _is_public_eligible(claim.privacy_tier, claim.archived):
            continue
        if claim.verification_state in _DISALLOWED_CLAIM_STATES:
            raise PrivacyViolationError(
                f"Privacy conflict: Claim '{claim.id}' is PUBLIC_APPROVED "
                f"but {claim.verification_state}."
            )
        if not _has_valid_approval(
            snapshot,
            target_id=claim.id,
            target_digest=record_content_digest(claim),
            destination=destination,
        ):
            continue
        public_claims.append(
            PublicClaimView(id=claim.id, entity_id=claim.entity_id, text=claim.text)
        )

    return PublicProjection(
        destination=destination,
        headline=headline,
        public_links=public_links,
        projects=public_projects,
        skills=public_skills,
        certifications=public_certs,
        educations=public_edu,
        claims=public_claims,
    )
