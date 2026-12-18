"""Canonical Knowledge Base snapshot, cross-record validation, digest, and schema export."""

import hashlib
import json
from typing import Any

from pydantic import Field, StrictInt, model_validator

from careeros.errors import SchemaMigrationError
from careeros.knowledge.entities import (
    AchievementRecord,
    AIProposal,
    ApprovalRecord,
    CareerEntityBase,
    CertificationRecord,
    CompetitionRecord,
    EducationRecord,
    EvidenceRecord,
    ExperienceRecord,
    FeedbackEvent,
    ModelVersion,
    PersonalProfile,
    ProjectFeature,
    ProjectRecord,
    RecoveryRecord,
    ReleaseManifest,
    RepositoryRecord,
    ResearchPublication,
    SkillRecord,
    SynchronisationRun,
    UserPreference,
    VerifiedClaim,
)
from careeros.models.common import (
    SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    StrictBaseModel,
    SupportedSchemaVersion,
)

# Fields included in canonical content digest: all 20 durable/config/model collections
# excluding volatile `sync_runs` timestamps and wrapper `revision`.
_DIGEST_EXCLUDED_FIELDS = frozenset({"sync_runs", "revision"})


class KnowledgeSnapshot(StrictBaseModel):
    """Cohesive, validated aggregate of all 21 Career Knowledge Base entity collections."""

    schema_version: SupportedSchemaVersion = SCHEMA_VERSION
    revision: StrictInt = Field(default=1, ge=1)
    profiles: list[PersonalProfile] = Field(default_factory=list)
    repositories: list[RepositoryRecord] = Field(default_factory=list)
    projects: list[ProjectRecord] = Field(default_factory=list)
    project_features: list[ProjectFeature] = Field(default_factory=list)
    skills: list[SkillRecord] = Field(default_factory=list)
    certifications: list[CertificationRecord] = Field(default_factory=list)
    educations: list[EducationRecord] = Field(default_factory=list)
    experiences: list[ExperienceRecord] = Field(default_factory=list)
    achievements: list[AchievementRecord] = Field(default_factory=list)
    competitions: list[CompetitionRecord] = Field(default_factory=list)
    publications: list[ResearchPublication] = Field(default_factory=list)
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    claims: list[VerifiedClaim] = Field(default_factory=list)
    preferences: list[UserPreference] = Field(default_factory=list)
    feedback_events: list[FeedbackEvent] = Field(default_factory=list)
    ai_proposals: list[AIProposal] = Field(default_factory=list)
    approvals: list[ApprovalRecord] = Field(default_factory=list)
    sync_runs: list[SynchronisationRun] = Field(default_factory=list)
    model_versions: list[ModelVersion] = Field(default_factory=list)
    release_manifests: list[ReleaseManifest] = Field(default_factory=list)
    recovery_records: list[RecoveryRecord] = Field(default_factory=list)

    def all_entities_by_id(self) -> dict[str, CareerEntityBase]:
        """Return a flat mapping of all entity IDs to records."""
        result: dict[str, CareerEntityBase] = {}
        for collection in self._entity_collections().values():
            for item in collection:
                result[item.id] = item
        return result

    def _entity_collections(self) -> dict[str, list[Any]]:
        return {
            "profiles": self.profiles,
            "repositories": self.repositories,
            "projects": self.projects,
            "project_features": self.project_features,
            "skills": self.skills,
            "certifications": self.certifications,
            "educations": self.educations,
            "experiences": self.experiences,
            "achievements": self.achievements,
            "competitions": self.competitions,
            "publications": self.publications,
            "evidence": self.evidence,
            "claims": self.claims,
            "preferences": self.preferences,
            "feedback_events": self.feedback_events,
            "ai_proposals": self.ai_proposals,
            "approvals": self.approvals,
            "sync_runs": self.sync_runs,
            "model_versions": self.model_versions,
            "release_manifests": self.release_manifests,
            "recovery_records": self.recovery_records,
        }

    @model_validator(mode="after")
    def _validate_uniqueness_and_references(self) -> "KnowledgeSnapshot":
        seen_ids: set[str] = set()
        for collection in self._entity_collections().values():
            for item in collection:
                item_id: str = item.id
                if item_id in seen_ids:
                    raise ValueError(f"Duplicate entity ID detected: '{item_id}'.")
                seen_ids.add(item_id)

        repo_ids = {r.id for r in self.repositories}
        proj_ids = {p.id for p in self.projects}
        skill_ids = {s.id for s in self.skills}
        cert_ids = {c.id for c in self.certifications}
        ev_ids = {e.id for e in self.evidence}
        claim_ids = {c.id for c in self.claims}
        prop_ids = {p.id for p in self.ai_proposals}
        appr_ids = {a.id for a in self.approvals}
        rel_ids = {r.id for r in self.release_manifests}

        for proj in self.projects:
            _assert_refs_exist(proj.repo_ids, repo_ids, f"Project '{proj.id}' repo_ids")
            _assert_refs_exist(proj.skill_ids, skill_ids, f"Project '{proj.id}' skill_ids")

        for feat in self.project_features:
            _assert_refs_exist([feat.project_id], proj_ids, f"ProjectFeature '{feat.id}'")
            _assert_refs_exist(feat.evidence_ids, ev_ids, f"ProjectFeature '{feat.id}' evidence")

        for skill in self.skills:
            _assert_refs_exist(skill.evidence_ids, ev_ids, f"Skill '{skill.id}' evidence")

        for cert in self.certifications:
            _assert_refs_exist(cert.evidence_ids, ev_ids, f"Certification '{cert.id}' evidence")
            if cert.superseded_by is not None:
                _assert_refs_exist(
                    [cert.superseded_by], cert_ids, f"Certification '{cert.id}' superseded_by"
                )

        for ach in self.achievements:
            _assert_refs_exist(ach.evidence_ids, ev_ids, f"Achievement '{ach.id}' evidence")

        for comp in self.competitions:
            if comp.project_id is not None:
                _assert_refs_exist([comp.project_id], proj_ids, f"Competition '{comp.id}' project")
            _assert_refs_exist(comp.evidence_ids, ev_ids, f"Competition '{comp.id}' evidence")

        for claim in self.claims:
            _assert_refs_exist([claim.entity_id], seen_ids, f"VerifiedClaim '{claim.id}' entity")
            _assert_refs_exist(claim.evidence_ids, ev_ids, f"VerifiedClaim '{claim.id}' evidence")

        for prop in self.ai_proposals:
            _assert_refs_exist([prop.target_id], seen_ids, f"AIProposal '{prop.id}' target")
            _assert_refs_exist(prop.claim_ids, claim_ids, f"AIProposal '{prop.id}' claims")
            _assert_refs_exist(prop.evidence_ids, ev_ids, f"AIProposal '{prop.id}' evidence")

        for fb in self.feedback_events:
            _assert_refs_exist([fb.target_id], seen_ids, f"FeedbackEvent '{fb.id}' target")
            if fb.proposal_id is not None:
                _assert_refs_exist([fb.proposal_id], prop_ids, f"FeedbackEvent '{fb.id}' proposal")

        for pref in self.preferences:
            _assert_refs_exist(pref.pinned_ids, seen_ids, f"UserPreference '{pref.id}' pinned")
            _assert_refs_exist(
                pref.excluded_ids, seen_ids, f"UserPreference '{pref.id}' excluded"
            )

        for appr in self.approvals:
            _assert_refs_exist([appr.target_id], seen_ids, f"ApprovalRecord '{appr.id}' target")

        for rel in self.release_manifests:
            if rel.approval_id is not None:
                _assert_refs_exist([rel.approval_id], appr_ids, f"Release '{rel.id}' approval")
            if rel.previous_release_id is not None:
                _assert_refs_exist(
                    [rel.previous_release_id], rel_ids, f"Release '{rel.id}' previous"
                )

        for rec in self.recovery_records:
            _assert_refs_exist([rec.release_id], rel_ids, f"RecoveryRecord '{rec.id}' release")
            if rec.restored_release_id is not None:
                _assert_refs_exist(
                    [rec.restored_release_id], rel_ids, f"RecoveryRecord '{rec.id}' restored"
                )

        return self

    def canonical_payload(self, *, for_digest: bool = False) -> dict[str, Any]:
        """Return deterministically ordered JSON-serialisable dict."""
        data = self.model_dump(mode="json")
        for key, items in data.items():
            if not isinstance(items, list):
                continue
            if key == "projects":
                data[key] = sorted(
                    items,
                    key=lambda p: (
                        p.get("display_order") is None,
                        p.get("display_order") or 0,
                        p["id"],
                    ),
                )
            else:
                data[key] = sorted(items, key=lambda item: item["id"])
        if for_digest:
            for excluded in _DIGEST_EXCLUDED_FIELDS:
                data.pop(excluded, None)
        return data

    def canonical_json(self) -> str:
        """Serialise snapshot to canonical sorted-key JSON."""
        return json.dumps(self.canonical_payload(for_digest=False), sort_keys=True, indent=2)

    def compute_digest(self) -> str:
        """Compute deterministic SHA-256 content digest (excluding volatile run timestamps)."""
        encoded = json.dumps(
            self.canonical_payload(for_digest=True),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _assert_refs_exist(refs: list[str], valid_ids: set[str], context: str) -> None:
    for ref in refs:
        if ref not in valid_ids:
            raise ValueError(f"Dangling reference in {context}: '{ref}' not found.")


def export_json_schemas() -> dict[str, dict[str, Any]]:
    """Export deterministic JSON Schemas directly from Pydantic models."""
    return {
        "KnowledgeSnapshot": KnowledgeSnapshot.model_json_schema(),
    }


def migrate_snapshot_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate or migrate a raw snapshot payload without silent downgrades."""
    version = raw.get("schema_version")
    if not isinstance(version, str) or not version:
        raise SchemaMigrationError("Missing or non-string 'schema_version' in snapshot.")
    if version in SUPPORTED_SCHEMA_VERSIONS:
        return raw
    raise SchemaMigrationError(
        f"Unsupported snapshot schema_version '{version}'; no migration path registered."
    )
