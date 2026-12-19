"""Allowlist-based AI disclosure boundary and sensitive-data detection (`MOD-04`)."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, StrictInt

from careeros.errors import PrivacyViolationError
from careeros.intelligence.models import (
    ApprovedEvidenceFact,
    ApprovedProjectContext,
    InferenceBudget,
    InferenceRequest,
    IntelligenceTaskType,
    PermittedCareerPreferences,
)
from careeros.knowledge.entities import EvidenceRecord
from careeros.knowledge.enums import (
    EvidenceSourceType,
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import project_public_knowledge
from careeros.knowledge.snapshot import KnowledgeSnapshot

_DISALLOWED_STATES = frozenset({VerificationState.DISPUTED, VerificationState.REVOKED})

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
    allow_credential_ids: bool = False


def assert_no_sensitive_content(text: str, *, field_label: str) -> None:
    """Fail closed if an outbound allowlisted field contains PII, secrets, or local paths."""
    for kind, pattern in _SENSITIVE_PATTERNS:
        if pattern.search(text):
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
        if key.casefold() in {"credential_id", "email", "phone", "address"} and (
            not policy.allow_credential_ids or key.casefold() != "credential_id"
        ):
            continue
        val = " ".join(raw_facts[key].split())[: policy.max_fact_value_chars]
        if not val:
            continue
        assert_no_sensitive_content(val, field_label=f"fact.{key}")
        out[key] = val
    return out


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

    Requires BOTH PUBLIC_APPROVED eligibility (via project_public_knowledge) AND explicit
    `ai_disclosure_allowed=True` on underlying repositories/projects.
    """
    active_policy = policy or AIDisclosurePolicy()
    active_budget = budget or InferenceBudget()
    active_prefs = preferences or PermittedCareerPreferences()

    public_proj = project_public_knowledge(snapshot, destination=destination)
    projects_by_id = {p.id: p for p in snapshot.projects}
    repos_by_id = {r.id: r for r in snapshot.repositories}
    evidence_by_id: dict[str, EvidenceRecord] = {ev.id: ev for ev in snapshot.evidence}
    skills_by_id = {s.id: s for s in snapshot.skills}

    approved_projects: list[ApprovedProjectContext] = []
    allowed_evidence_ids: set[str] = set()
    total_chars = 0

    for pub_p in public_proj.projects:
        raw_p = projects_by_id[pub_p.id]
        if not raw_p.ai_disclosure_allowed:
            continue
        if any(not repos_by_id[rid].ai_disclosure_allowed for rid in raw_p.repo_ids):
            continue

        assert_no_sensitive_content(pub_p.title, field_label="project.title")
        if pub_p.summary is not None:
            assert_no_sensitive_content(pub_p.summary, field_label="project.summary")

        project_ev_set: set[str] = set()
        for sid in raw_p.skill_ids:
            if sid in skills_by_id:
                project_ev_set.update(skills_by_id[sid].evidence_ids)
        for feat in snapshot.project_features:
            if feat.project_id == raw_p.id:
                project_ev_set.update(feat.evidence_ids)
        for claim in snapshot.claims:
            if claim.entity_id == raw_p.id:
                project_ev_set.update(claim.evidence_ids)
        repo_nodes = {repos_by_id[rid].github_node_id for rid in raw_p.repo_ids}
        for ev_item in snapshot.evidence:
            if ev_item.stable_source_id in repo_nodes:
                project_ev_set.add(ev_item.id)

        project_ev_ids: list[str] = []
        for eid in sorted(project_ev_set):
            ev = evidence_by_id.get(eid)
            if (
                ev is None
                or not ev.is_current
                or ev.verification_state in _DISALLOWED_STATES
                or ev.source_type == EvidenceSourceType.CERTIFICATE_DOCUMENT
                or ev.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            ):
                continue
            project_ev_ids.append(eid)
            allowed_evidence_ids.add(eid)

        ctx = ApprovedProjectContext(
            project_id=pub_p.id,
            title=pub_p.title,
            summary=pub_p.summary,
            technologies=sorted(
                skills_by_id[sid].name
                for sid in raw_p.skill_ids
                if sid in skills_by_id
                and skills_by_id[sid].privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            ),
            public_repo_urls=list(pub_p.public_repo_urls),
            evidence_ids=project_ev_ids,
        )
        total_chars += len(ctx.title) + len(ctx.summary or "")
        if (
            total_chars > active_policy.max_total_chars
            or total_chars > active_budget.max_input_chars
        ):
            raise PrivacyViolationError("Outbound AI disclosure exceeds character budget.")
        approved_projects.append(ctx)

    approved_evidence: list[ApprovedEvidenceFact] = []
    for eid in sorted(allowed_evidence_ids):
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
        fact_obj = ApprovedEvidenceFact(
            evidence_id=ev.id,
            source_type=ev.source_type.value,
            stable_source_id=ev.stable_source_id,
            source_digest=ev.source_digest,
            sanitised_facts=facts,
            technologies=techs,
        )
        total_chars += len(fact_obj.stable_source_id) + sum(
            len(k) + len(v) for k, v in facts.items()
        )
        if (
            total_chars > active_policy.max_total_chars
            or total_chars > active_budget.max_input_chars
        ):
            raise PrivacyViolationError("Outbound AI disclosure exceeds character budget.")
        approved_evidence.append(fact_obj)

    for role in active_prefs.target_roles:
        assert_no_sensitive_content(role, field_label="preferences.target_roles")

    return InferenceRequest(
        task_type=task_type,
        approved_evidence=approved_evidence,
        approved_projects=approved_projects,
        preferences=active_prefs,
        budget=active_budget,
    )
