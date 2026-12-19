"""Allowlist-based AI disclosure boundary and full outbound payload validation."""

from __future__ import annotations

import json
import re

from pydantic import BaseModel, ConfigDict, Field, StrictInt

from careeros.errors import PrivacyViolationError
from careeros.intelligence.models import (
    ApprovedCertificationContext,
    ApprovedEvidenceFact,
    ApprovedProjectContext,
    InferenceBudget,
    InferenceRequest,
    IntelligenceTaskType,
    PermittedCareerPreferences,
)
from careeros.knowledge.entities import EvidenceRecord
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import project_public_knowledge
from careeros.knowledge.snapshot import KnowledgeSnapshot

_DISALLOWED_STATES = frozenset({VerificationState.DISPUTED, VerificationState.REVOKED})
_ALLOWED_FACT_KEYS = frozenset(
    {"language", "framework", "topic", "license", "test_status", "ci_status", "runtime"}
)

_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "phone_number",
        re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)"),
    ),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{10,}\b", re.I)),
    ("local_path", re.compile(r"(?:[A-Za-z]:\\[^\s]+|/(?:home|Users)/[^\s]+)")),
)


class AIDisclosurePolicy(BaseModel):
    """Strict bounds and flags governing external AI disclosure."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_fact_value_chars: StrictInt = Field(default=200, ge=32, le=500)
    max_total_chars: StrictInt = Field(default=10_000, ge=256, le=40_000)
    max_projects: StrictInt = Field(default=10, ge=1, le=50)
    max_evidence: StrictInt = Field(default=25, ge=1, le=100)
    max_certifications: StrictInt = Field(default=10, ge=1, le=50)
    allow_credential_ids: bool = False


def has_sensitive_content(text: str) -> str | None:
    """Return matching sensitive pattern name if present, else None."""
    for kind, pattern in _SENSITIVE_PATTERNS:
        if pattern.search(text):
            return kind
    return None


def assert_no_sensitive_content(text: str, *, field_label: str) -> None:
    """Fail closed without echoing raw text if sensitive patterns are detected."""
    kind = has_sensitive_content(text)
    if kind is not None:
        raise PrivacyViolationError(
            f"Outbound AI disclosure blocked: sensitive pattern ({kind}) in '{field_label}'."
        )


def _sanitise_fact_map(
    raw_facts: dict[str, str],
    *,
    policy: AIDisclosurePolicy,
) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in sorted(raw_facts):
        norm_key = key.casefold()
        if norm_key not in _ALLOWED_FACT_KEYS:
            continue
        assert_no_sensitive_content(key, field_label="fact_key")
        raw_val = " ".join(raw_facts[key].split())
        if not raw_val:
            continue
        # Check sensitive content BEFORE truncation so truncation cannot hide a pattern
        assert_no_sensitive_content(raw_val, field_label=f"fact.{key}")
        out[key] = raw_val[: policy.max_fact_value_chars]
    return out


def _effective_contribution_scope(evidence_list: list[EvidenceRecord]) -> ContributionScope:
    scopes = {ev.contribution_scope for ev in evidence_list}
    if scopes == {ContributionScope.INDIVIDUAL_CONTRIBUTION}:
        return ContributionScope.INDIVIDUAL_CONTRIBUTION
    if ContributionScope.PROJECT_IMPLEMENTATION in scopes:
        return ContributionScope.PROJECT_IMPLEMENTATION
    return ContributionScope.UNSPECIFIED


def build_disclosable_inference_request(
    snapshot: KnowledgeSnapshot,
    *,
    task_type: IntelligenceTaskType,
    destination: PublicationDestination = PublicationDestination.PUBLIC_PORTFOLIO,
    preferences: PermittedCareerPreferences | None = None,
    budget: InferenceBudget | None = None,
    policy: AIDisclosurePolicy | None = None,
) -> InferenceRequest:
    """Construct an allowlisted InferenceRequest strictly from effective public projections.

    Enforces BOTH PUBLIC_APPROVED eligibility AND explicit `ai_disclosure_allowed=True`
    on every underlying Project, Repository, Skill, Evidence, and Certification record.
    """
    active_policy = policy or AIDisclosurePolicy()
    active_budget = budget or InferenceBudget()
    active_prefs = preferences or PermittedCareerPreferences()

    public_proj = project_public_knowledge(snapshot, destination=destination)
    projects_by_id = {p.id: p for p in snapshot.projects}
    repos_by_id = {r.id: r for r in snapshot.repositories}
    evidence_by_id: dict[str, EvidenceRecord] = {ev.id: ev for ev in snapshot.evidence}
    skills_by_id = {s.id: s for s in snapshot.skills}
    skills_by_name = {s.name: s for s in snapshot.skills}
    certs_by_id = {c.id: c for c in snapshot.certifications}

    approved_projects: list[ApprovedProjectContext] = []
    approved_certs: list[ApprovedCertificationContext] = []
    allowed_evidence_ids: set[str] = set()

    for pub_p in public_proj.projects[: active_policy.max_projects]:
        raw_p = projects_by_id[pub_p.id]
        if not raw_p.ai_disclosure_allowed or raw_p.archived or raw_p.excluded:
            continue
        if any(
            (not repos_by_id[rid].ai_disclosure_allowed or repos_by_id[rid].archived)
            for rid in raw_p.repo_ids
        ):
            continue

        assert_no_sensitive_content(pub_p.title, field_label="project.title")
        if pub_p.summary is not None:
            assert_no_sensitive_content(pub_p.summary, field_label="project.summary")
        for url in pub_p.public_repo_urls:
            assert_no_sensitive_content(url, field_label="project.public_repo_url")

        # Use public_proj's already-approved skill names, plus AI disclosure & archival checks
        approved_skill_names: list[str] = []
        project_ev_set: set[str] = set()
        for skill_name in pub_p.skills:
            skill_rec = skills_by_name.get(skill_name)
            if (
                skill_rec is not None
                and not skill_rec.archived
                and skill_rec.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                and skill_rec.ai_disclosure_allowed
            ):
                assert_no_sensitive_content(skill_rec.name, field_label="skill.name")
                approved_skill_names.append(skill_rec.name)
                project_ev_set.update(skill_rec.evidence_ids)

        for sid in raw_p.skill_ids:
            s_obj = skills_by_id.get(sid)
            if (
                s_obj is not None
                and s_obj.ai_disclosure_allowed
                and not s_obj.archived
                and s_obj.name in approved_skill_names
            ):
                project_ev_set.update(s_obj.evidence_ids)

        for feat in snapshot.project_features:
            if (
                feat.project_id == raw_p.id
                and feat.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                and feat.ai_disclosure_allowed
            ):
                project_ev_set.update(feat.evidence_ids)

        for claim in snapshot.claims:
            if (
                claim.entity_id == raw_p.id
                and claim.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                and claim.ai_disclosure_allowed
            ):
                project_ev_set.update(claim.evidence_ids)

        repo_nodes = {repos_by_id[rid].github_node_id for rid in raw_p.repo_ids}
        for ev_item in snapshot.evidence:
            if ev_item.stable_source_id in repo_nodes:
                project_ev_set.add(ev_item.id)

        project_ev_recs: list[EvidenceRecord] = []
        for eid in sorted(project_ev_set):
            ev = evidence_by_id.get(eid)
            if (
                ev is None
                or not ev.is_current
                or ev.archived
                or not ev.ai_disclosure_allowed
                or ev.verification_state in _DISALLOWED_STATES
                or ev.source_type == EvidenceSourceType.CERTIFICATE_DOCUMENT
                or ev.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            ):
                continue
            project_ev_recs.append(ev)
            allowed_evidence_ids.add(eid)

        approved_projects.append(
            ApprovedProjectContext(
                project_id=pub_p.id,
                title=pub_p.title,
                summary=pub_p.summary,
                contribution_scope=_effective_contribution_scope(project_ev_recs),
                technologies=sorted(set(approved_skill_names)),
                public_repo_urls=list(pub_p.public_repo_urls),
                evidence_ids=[ev.id for ev in project_ev_recs],
            )
        )

    for pub_c in public_proj.certifications[: active_policy.max_certifications]:
        raw_c = certs_by_id[pub_c.id]
        if not raw_c.ai_disclosure_allowed or raw_c.archived:
            continue
        assert_no_sensitive_content(pub_c.title, field_label="certification.title")
        assert_no_sensitive_content(pub_c.issuer, field_label="certification.issuer")
        cert_ev_ids: list[str] = []
        for eid in sorted(raw_c.evidence_ids):
            ev = evidence_by_id.get(eid)
            if (
                ev is None
                or not ev.is_current
                or ev.archived
                or not ev.ai_disclosure_allowed
                or ev.verification_state in _DISALLOWED_STATES
                or ev.source_type == EvidenceSourceType.CERTIFICATE_DOCUMENT
                or ev.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            ):
                continue
            cert_ev_ids.append(eid)
            allowed_evidence_ids.add(eid)
        approved_certs.append(
            ApprovedCertificationContext(
                cert_id=raw_c.id,
                title=raw_c.title,
                issuer=raw_c.issuer,
                issue_date=raw_c.issue_date,
                expiry_date=raw_c.expiry_date,
                evidence_ids=cert_ev_ids,
            )
        )

    approved_evidence: list[ApprovedEvidenceFact] = []
    for eid in sorted(allowed_evidence_ids)[: active_policy.max_evidence]:
        ev = evidence_by_id[eid]
        facts = _sanitise_fact_map(ev.manifest_facts, policy=active_policy)
        assert_no_sensitive_content(ev.stable_source_id, field_label="evidence.stable_source_id")
        techs = sorted(
            {
                t
                for proj in approved_projects
                if eid in proj.evidence_ids
                for t in proj.technologies
            }
        )
        approved_evidence.append(
            ApprovedEvidenceFact(
                evidence_id=ev.id,
                source_type=ev.source_type.value,
                stable_source_id=ev.stable_source_id,
                source_digest=ev.source_digest,
                contribution_scope=ev.contribution_scope,
                sanitised_facts=facts,
                technologies=techs,
            )
        )

    for role in active_prefs.target_roles:
        assert_no_sensitive_content(role, field_label="preferences.target_roles")
    assert_no_sensitive_content(active_prefs.bullet_style, field_label="preferences.bullet_style")

    req = InferenceRequest(
        task_type=task_type,
        destination=destination,
        approved_evidence=approved_evidence,
        approved_projects=approved_projects,
        approved_certifications=approved_certs,
        preferences=active_prefs,
        budget=active_budget,
    )
    serialised_bytes = len(
        json.dumps(req.model_dump(mode="json"), separators=(",", ":")).encode("utf-8")
    )
    if (
        serialised_bytes > active_policy.max_total_chars
        or serialised_bytes > active_budget.max_input_chars
    ):
        raise PrivacyViolationError("Outbound AI disclosure exceeds serialised byte budget.")
    return req
